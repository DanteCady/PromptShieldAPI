import uuid
from typing import Optional

from app.core.config import Settings, get_settings
from app.models.schemas import (
    Decision,
    Finding,
    FindingCategory,
    FindingSeverity,
    ScanRequest,
    ScanResponse,
    ScanSummary,
)
from app.services.detectors import ALL_DETECTORS, DETECTORS_BY_CATEGORY
from app.services.detectors.base import Detector, DetectorMatch

SEVERITY_WEIGHTS: dict[FindingSeverity, int] = {
    FindingSeverity.LOW: 8,
    FindingSeverity.MEDIUM: 18,
    FindingSeverity.HIGH: 32,
    FindingSeverity.CRITICAL: 45,
}


def _select_detectors(
    categories: Optional[list[FindingCategory]],
) -> list[Detector]:
    if not categories:
        return ALL_DETECTORS
    selected: list[Detector] = []
    for category in categories:
        selected.extend(DETECTORS_BY_CATEGORY[category.value])
    return selected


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


def calculate_risk_score(findings: list[Finding]) -> int:
    if not findings:
        return 0
    raw = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    return min(100, raw)


def determine_decision(
    risk_score: int,
    findings: list[Finding],
    *,
    threshold_warn: int,
    threshold_block: int,
) -> Decision:
    if any(f.severity == FindingSeverity.CRITICAL for f in findings):
        return Decision.BLOCK
    if risk_score >= threshold_block:
        return Decision.BLOCK
    if risk_score >= threshold_warn:
        return Decision.WARN
    return Decision.ALLOW


def redact_prompt(prompt: str, matches: list[DetectorMatch]) -> str:
    if not matches:
        return prompt
    ordered = sorted(matches, key=lambda m: m.start, reverse=True)
    redacted = prompt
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


class PromptScanner:
    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()

    def scan(self, request: ScanRequest) -> ScanResponse:
        detectors = _select_detectors(request.categories)
        all_matches: list[DetectorMatch] = []
        findings: list[Finding] = []

        for detector in detectors:
            for match in detector.scan(request.prompt):
                all_matches.append(match)
                findings.append(detector.to_finding(match))

        findings = _dedupe_findings(findings)
        risk_score = calculate_risk_score(findings)

        threshold_warn = (
            request.threshold_warn
            if request.threshold_warn is not None
            else self.settings.default_decision_threshold_warn
        )
        threshold_block = (
            request.threshold_block
            if request.threshold_block is not None
            else self.settings.default_decision_threshold_block
        )

        decision = determine_decision(
            risk_score,
            findings,
            threshold_warn=threshold_warn,
            threshold_block=threshold_block,
        )

        redacted_prompt: Optional[str] = None
        if request.redact and all_matches:
            redacted_prompt = redact_prompt(request.prompt, all_matches)

        return ScanResponse(
            risk_score=risk_score,
            decision=decision,
            findings=findings,
            summary=build_summary(findings),
            redacted_prompt=redacted_prompt,
            scanned_length=len(request.prompt),
            scan_id=str(uuid.uuid4()),
        )
