from typing import Optional

from app.core.config import Settings, get_settings
from app.models.schemas import ScanRequest, ScanResponse
from app.services.scan_pipeline import ScanPipeline, ScanSource


class PromptScanner:
    """Thin wrapper over ScanPipeline for backward compatibility."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self._pipeline = ScanPipeline(self.settings)

    def scan(self, request: ScanRequest) -> ScanResponse:
        return self._pipeline.scan_request(request, source=ScanSource.INPUT)


# Re-export pipeline helpers for tests
from app.services.scan_pipeline import (  # noqa: E402, F401
    calculate_risk_score,
    determine_decision,
    redact_text as redact_prompt,
)
