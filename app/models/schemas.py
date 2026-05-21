from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"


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


class ScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=100_000)
    redact: bool = Field(
        True, description="Return a redacted version of the prompt when risks are found"
    )
    categories: Optional[list[FindingCategory]] = Field(
        None, description="Limit scan to specific categories; omit to scan all"
    )
    threshold_warn: Optional[int] = Field(
        None, ge=0, le=100, description="Risk score at or above triggers warn"
    )
    threshold_block: Optional[int] = Field(
        None, ge=0, le=100, description="Risk score at or above triggers block"
    )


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


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str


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
