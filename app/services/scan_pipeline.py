import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from app.core.config import Settings, get_settings
from app.models.schemas import (
    ChatMessage,
    Decision,
    Finding,
    FindingCategory,
    FindingSeverity,
    MessageRole,
    RecommendedAction,
    ScanMode,
    ScanRequest,
    ScanResponse,
    ScanSummary,
)
from app.services.detectors import ALL_DETECTORS, DETECTORS_BY_CATEGORY, OUTPUT_DETECTORS
from app.services.detectors.base import Detector, DetectorMatch
from app.services.detectors.custom import build_custom_detectors
from app.services.detectors.ml import run_ml_layer
from app.services.policies import PolicyConfig, get_policy_config, resolve_policy_id
from app.services.review_webhook import resolve_review_webhook_url

SEVERITY_WEIGHTS: dict[FindingSeverity, int] = {
    FindingSeverity.LOW: 8,
    FindingSeverity.MEDIUM: 18,
    FindingSeverity.HIGH: 32,
    FindingSeverity.CRITICAL: 45,
}

ROLE_MULTIPLIERS: dict[Optional[MessageRole], float] = {
    MessageRole.SYSTEM: 1.35,
    MessageRole.DEVELOPER: 1.25,
    MessageRole.USER: 1.0,
    MessageRole.ASSISTANT: 0.9,
    MessageRole.TOOL: 0.85,
    None: 1.0,
}


class ScanSource(str, Enum):
    INPUT = "input"
    OUTPUT = "output"
    DOCUMENT = "document"


@dataclass
class TextSegment:
    text: str
    role: Optional[MessageRole] = None
    offset: int = 0


@dataclass
class ScanContext:
    source: ScanSource = ScanSource.INPUT
    segments: list[TextSegment] = field(default_factory=list)
    policy: PolicyConfig = field(default_factory=lambda: get_policy_config("default"))
    mode: ScanMode = ScanMode.FAST
    categories: Optional[list[FindingCategory]] = None
    custom_block: Optional[list[str]] = None
    custom_allow: Optional[list[str]] = None
    threshold_warn: Optional[int] = None
    threshold_block: Optional[int] = None
    redact: bool = True
    review_webhook_url: Optional[str] = None
    enable_review: bool = False


def segments_from_prompt(prompt: str) -> list[TextSegment]:
    return [TextSegment(text=prompt, role=None, offset=0)]


def segments_from_messages(messages: list[ChatMessage]) -> list[TextSegment]:
    segments: list[TextSegment] = []
    offset = 0
    for msg in messages:
        segments.append(TextSegment(text=msg.content, role=msg.role, offset=offset))
        offset += len(msg.content) + 1
    return segments


def flatten_segments(segments: list[TextSegment]) -> str:
    return "\n".join(s.text for s in segments)


def _select_detectors(
    categories: Optional[list[FindingCategory]],
    source: ScanSource,
    extra: list[Detector],
) -> list[Detector]:
    if source == ScanSource.OUTPUT:
        base = list(OUTPUT_DETECTORS)
    else:
        base = list(ALL_DETECTORS) if not categories else []
        for category in categories or []:
            base.extend(DETECTORS_BY_CATEGORY[category.value])
    return base + extra


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int, int]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.id, finding.start or -1, finding.end or -1)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _apply_allow_list(findings: list[Finding], allow_ids: set[str]) -> list[Finding]:
    return [f for f in findings if f.id not in allow_ids]


def calculate_risk_score(
    findings: list[Finding],
    policy: Optional[PolicyConfig] = None,
) -> int:
    if not findings:
        return 0
    policy = policy or get_policy_config("default")
    raw = 0.0
    for f in findings:
        weight = SEVERITY_WEIGHTS[f.severity]
        weight *= policy.severity_multipliers.get(f.severity.value, 1.0)
        weight *= policy.category_multipliers.get(f.category.value, 1.0)
        weight *= ROLE_MULTIPLIERS.get(f.context_role, 1.0)
        raw += weight
    return min(100, int(raw))


def determine_decision(
    risk_score: int,
    findings: list[Finding],
    *,
    threshold_warn: int,
    threshold_block: int,
    enable_review: bool = False,
    review_threshold: int = 55,
) -> Decision:
    if any(f.severity == FindingSeverity.CRITICAL for f in findings):
        return Decision.BLOCK
    if risk_score >= threshold_block:
        return Decision.BLOCK
    if enable_review and threshold_warn <= risk_score < threshold_block:
        if risk_score >= review_threshold:
            return Decision.REVIEW
    if risk_score >= threshold_warn:
        return Decision.WARN
    return Decision.ALLOW


def recommended_action_for(decision: Decision, redact: bool) -> RecommendedAction:
    if decision == Decision.BLOCK:
        return RecommendedAction.BLOCK
    if decision == Decision.REVIEW:
        return RecommendedAction.HUMAN_REVIEW
    if decision == Decision.WARN:
        return RecommendedAction.REDACT_AND_SEND if redact else RecommendedAction.HUMAN_REVIEW
    return RecommendedAction.ALLOW


def redact_text(text: str, matches: list[DetectorMatch]) -> str:
    if not matches:
        return text
    ordered = sorted(matches, key=lambda m: m.start, reverse=True)
    redacted = text
    for match in ordered:
        placeholder = f"[REDACTED:{match.start}-{match.end}]"
        redacted = redacted[: match.start] + placeholder + redacted[match.end :]
    return redacted


def build_summary(findings: list[Finding]) -> ScanSummary:
    return ScanSummary(
        pii_count=sum(1 for f in findings if f.category == FindingCategory.PII),
        secret_count=sum(1 for f in findings if f.category == FindingCategory.SECRET),
        injection_count=sum(
            1 for f in findings if f.category == FindingCategory.INJECTION
        ),
        compliance_count=sum(
            1 for f in findings if f.category == FindingCategory.COMPLIANCE
        ),
    )


def _global_offset(segment: TextSegment, local_start: int) -> int:
    return segment.offset + local_start


def _finding_with_role(
    detector: Detector, match: DetectorMatch, segment: TextSegment
) -> Finding:
    finding = detector.to_finding(match)
    if segment.role is not None:
        finding = finding.model_copy(
            update={
                "context_role": segment.role,
                "start": _global_offset(segment, match.start),
                "end": _global_offset(segment, match.end),
            }
        )
    else:
        finding = finding.model_copy(
            update={
                "start": _global_offset(segment, match.start),
                "end": _global_offset(segment, match.end),
            }
        )
    return finding


class ScanPipeline:
    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()

    def run(self, ctx: ScanContext) -> ScanResponse:
        started = time.perf_counter()
        full_text = flatten_segments(ctx.segments)
        custom = build_custom_detectors(ctx.custom_block, ctx.custom_allow)
        detectors = _select_detectors(ctx.categories, ctx.source, custom)
        if ctx.policy.enabled_categories:
            allowed = set(ctx.policy.enabled_categories)
            detectors = [d for d in detectors if d.category.value in allowed]

        all_matches: list[DetectorMatch] = []
        findings: list[Finding] = []
        allow_ids = {d.id for d in custom if d.id.startswith("custom.allow.")}

        for segment in ctx.segments:
            for detector in detectors:
                for match in detector.scan(segment.text):
                    global_match = DetectorMatch(
                        start=_global_offset(segment, match.start),
                        end=_global_offset(segment, match.end),
                        matched_text=match.matched_text,
                    )
                    all_matches.append(global_match)
                    findings.append(_finding_with_role(detector, match, segment))

        if ctx.mode in (ScanMode.BALANCED, ScanMode.PARANOID):
            ml_findings = run_ml_layer(
                full_text,
                mode=ctx.mode,
                enabled=self.settings.enable_ml_judge,
            )
            findings.extend(ml_findings)

        findings = _dedupe_findings(findings)
        findings = _apply_allow_list(findings, allow_ids)

        risk_score = calculate_risk_score(findings, ctx.policy)
        threshold_warn = (
            ctx.threshold_warn
            if ctx.threshold_warn is not None
            else ctx.policy.threshold_warn
        )
        threshold_block = (
            ctx.threshold_block
            if ctx.threshold_block is not None
            else ctx.policy.threshold_block
        )

        decision = determine_decision(
            risk_score,
            findings,
            threshold_warn=threshold_warn,
            threshold_block=threshold_block,
            enable_review=ctx.enable_review,
            review_threshold=ctx.policy.review_threshold,
        )

        redacted_prompt: Optional[str] = None
        if ctx.redact and all_matches:
            redacted_prompt = redact_text(full_text, all_matches)

        latency_ms = int((time.perf_counter() - started) * 1000)
        policy_id = ctx.policy.id

        return ScanResponse(
            risk_score=risk_score,
            decision=decision,
            findings=findings,
            summary=build_summary(findings),
            redacted_prompt=redacted_prompt,
            scanned_length=len(full_text),
            scan_id=str(uuid.uuid4()),
            recommended_action=recommended_action_for(decision, ctx.redact),
            rules_version=self.settings.rules_version,
            latency_ms=latency_ms,
            policy_id=policy_id,
            mode=ctx.mode,
        )

    def scan_request(
        self,
        request: ScanRequest,
        *,
        source: ScanSource = ScanSource.INPUT,
    ) -> ScanResponse:
        if request.messages:
            segments = segments_from_messages(request.messages)
        else:
            segments = segments_from_prompt(request.prompt or "")

        policy_id = resolve_policy_id(request.policy, request.policy_id)
        policy = get_policy_config(policy_id)

        ctx = ScanContext(
            source=source,
            segments=segments,
            policy=policy,
            mode=request.mode or ScanMode.FAST,
            categories=request.categories,
            custom_block=request.custom_block,
            custom_allow=request.custom_allow,
            threshold_warn=request.threshold_warn,
            threshold_block=request.threshold_block,
            redact=request.redact,
            enable_review=policy.enable_review,
            review_webhook_url=resolve_review_webhook_url(
                request, policy, self.settings
            ),
        )
        return self.run(ctx)

    def scan_text(
        self,
        text: str,
        *,
        source: ScanSource = ScanSource.INPUT,
        policy_id: str = "default",
        mode: ScanMode = ScanMode.FAST,
        redact: bool = True,
        categories: Optional[list[FindingCategory]] = None,
    ) -> ScanResponse:
        ctx = ScanContext(
            source=source,
            segments=segments_from_prompt(text),
            policy=get_policy_config(policy_id),
            mode=mode,
            categories=categories,
            redact=redact,
        )
        return self.run(ctx)

    def scan_document_chunks(
        self,
        text: str,
        *,
        chunk_size: int = 4000,
        policy_id: str = "default",
        mode: ScanMode = ScanMode.FAST,
        redact: bool = True,
    ) -> ScanResponse:
        chunks: list[TextSegment] = []
        offset = 0
        for i in range(0, len(text), chunk_size):
            chunk = text[i : i + chunk_size]
            chunks.append(TextSegment(text=chunk, role=None, offset=offset))
            offset += len(chunk)

        if not chunks:
            chunks = [TextSegment(text="", offset=0)]

        ctx = ScanContext(
            source=ScanSource.DOCUMENT,
            segments=chunks,
            policy=get_policy_config(policy_id),
            mode=mode,
            redact=redact,
        )
        result = self.run(ctx)
        return result
