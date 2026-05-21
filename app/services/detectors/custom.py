import re
from typing import Optional

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector, DetectorMatch


class InlineRegexDetector(Detector):
    def __init__(
        self,
        detector_id: str,
        pattern: str,
        *,
        is_allow: bool = False,
        severity: FindingSeverity = FindingSeverity.HIGH,
    ) -> None:
        self.id = detector_id
        self.category = FindingCategory.COMPLIANCE
        self.title = "Custom allow rule" if is_allow else "Custom block rule"
        self.description = (
            "Matched a customer-defined allow pattern."
            if is_allow
            else "Matched a customer-defined block pattern."
        )
        self.severity = FindingSeverity.LOW if is_allow else severity
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self._is_allow = is_allow

    def scan(self, text: str) -> list[DetectorMatch]:
        if self._is_allow:
            return []
        return self._find_matches(text)


def build_custom_detectors(
    custom_block: Optional[list[str]],
    custom_allow: Optional[list[str]],
) -> list[Detector]:
    detectors: list[Detector] = []
    for i, pattern in enumerate(custom_block or []):
        try:
            detectors.append(
                InlineRegexDetector(f"custom.block.{i}", pattern, is_allow=False)
            )
        except re.error:
            continue
    for i, pattern in enumerate(custom_allow or []):
        try:
            detectors.append(
                InlineRegexDetector(f"custom.allow.{i}", pattern, is_allow=True)
            )
        except re.error:
            continue
    return detectors
