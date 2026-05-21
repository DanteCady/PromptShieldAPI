from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator


class Decision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"
    REVIEW = "review"


class RecommendedAction(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    REDACT_AND_SEND = "redact_and_send"
    HUMAN_REVIEW = "human_review"


class ScanMode(str, Enum):
    FAST = "fast"
    BALANCED = "balanced"
    PARANOID = "paranoid"


class PolicyPackId(str, Enum):
    DEFAULT = "default"
    HEALTHCARE = "healthcare"
    FINTECH = "fintech"
    CONSUMER = "consumer"
    INTERNAL_COPILOT = "internal_copilot"


class MessageRole(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    DEVELOPER = "developer"


class FindingSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(str, Enum):
    PII = "pii"
    SECRET = "secret"
    INJECTION = "injection"
    COMPLIANCE = "compliance"


class Finding(BaseModel):
    id: str = Field(..., description="Stable detector identifier")
    category: FindingCategory
    severity: FindingSeverity
    title: str
    description: str
    matched_text: Optional[str] = Field(
        None, description="Redacted or truncated match preview"
    )
    start: Optional[int] = Field(None, description="Start offset in original prompt")
    end: Optional[int] = Field(None, description="End offset in original prompt")
    confidence: float = Field(1.0, ge=0.0, le=1.0)
    context_role: Optional[MessageRole] = Field(
        None, description="Chat role when scan used messages[]"
    )


class ChatMessage(BaseModel):
    role: MessageRole
    content: str = Field(..., min_length=1, max_length=100_000)


class ScanRequest(BaseModel):
    prompt: Optional[str] = Field(
        None, max_length=100_000, description="Single text to scan"
    )
    messages: Optional[list[ChatMessage]] = Field(
        None, description="Chat messages with roles (alternative to prompt)"
    )
    redact: bool = Field(
        True, description="Return a redacted version of the prompt when risks are found"
    )
    categories: Optional[list[FindingCategory]] = Field(
        None, description="Limit scan to specific categories; omit to scan all"
    )
    policy: Optional[PolicyPackId] = Field(
        None, description="Built-in industry policy pack"
    )
    policy_id: Optional[str] = Field(
        None, description="Stored policy id from /v1/policies (overrides policy pack)"
    )
    mode: Optional[ScanMode] = Field(
        ScanMode.FAST,
        description="fast=regex only; balanced/paranoid add heuristic semantic layer",
    )
    review_webhook_url: Optional[str] = Field(
        None,
        max_length=2048,
        description="HTTPS URL notified when decision is review (overrides policy pack URL)",
    )
    threshold_warn: Optional[int] = Field(
        None, ge=0, le=100, description="Risk score at or above triggers warn"
    )
    threshold_block: Optional[int] = Field(
        None, ge=0, le=100, description="Risk score at or above triggers block"
    )
    custom_block: Optional[list[str]] = Field(
        None, max_length=20, description="Regex patterns to block (Pro+)"
    )
    custom_allow: Optional[list[str]] = Field(
        None, max_length=20, description="Regex patterns to allow (suppress matches)"
    )

    @model_validator(mode="after")
    def require_prompt_or_messages(self) -> "ScanRequest":
        if not self.prompt and not self.messages:
            raise ValueError("Either prompt or messages is required")
        if self.messages and len(self.messages) < 1:
            raise ValueError("messages must not be empty")
        return self


class ScanSummary(BaseModel):
    pii_count: int = 0
    secret_count: int = 0
    injection_count: int = 0
    compliance_count: int = 0


class ScanResponse(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    decision: Decision
    findings: list[Finding]
    summary: ScanSummary
    redacted_prompt: Optional[str] = None
    scanned_length: int
    scan_id: str
    recommended_action: RecommendedAction = RecommendedAction.ALLOW
    rules_version: str = "1.0.0"
    latency_ms: int = 0
    policy_id: str = "default"
    mode: ScanMode = ScanMode.FAST


class BatchScanRequest(BaseModel):
    prompts: list[str] = Field(..., min_length=1, max_length=100)
    redact: bool = True
    policy: Optional[PolicyPackId] = None
    mode: Optional[ScanMode] = ScanMode.FAST


class BatchScanResponse(BaseModel):
    results: list[ScanResponse]
    count: int


class DocumentScanRequest(BaseModel):
    document: str = Field(..., min_length=1, max_length=500_000)
    chunk_size: int = Field(4000, ge=500, le=20_000)
    redact: bool = True
    policy: Optional[PolicyPackId] = None
    mode: Optional[ScanMode] = ScanMode.FAST


class FeedbackRequest(BaseModel):
    scan_id: str
    finding_id: Optional[str] = None
    false_positive: bool = True
    comment: Optional[str] = Field(None, max_length=1000)


class FeedbackResponse(BaseModel):
    status: str = "accepted"
    feedback_id: str


class PolicyPackInfo(BaseModel):
    id: str
    name: str
    description: str
    enable_review: bool = False
    has_review_webhook: bool = False


class StoredPolicyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    yaml_content: str = Field(..., min_length=1)


class StoredPolicyResponse(BaseModel):
    id: str
    name: str
    yaml_content: str
    created_at: datetime


class EvidenceReport(BaseModel):
    from_date: datetime
    to_date: datetime
    total_scans: int
    blocked: int
    warned: int
    reviewed: int
    allowed: int
    by_category: dict[str, int]
    policy_versions: dict[str, int]
    rules_version: str


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    rules_version: str = "1.0.0"


class CategoryInfo(BaseModel):
    id: FindingCategory
    name: str
    description: str
    detectors_count: int


class DetectorInfo(BaseModel):
    id: str
    category: FindingCategory
    title: str
    description: str
    severity: FindingSeverity


class UpgradeRequiredDetail(BaseModel):
    detail: str
    upgrade_required: bool = True
    feature: Optional[str] = None


class WebhookPayload(BaseModel):
    scan_id: str
    decision: Decision
    risk_score: int
    policy_id: str
    preview: str
    timestamp: datetime
