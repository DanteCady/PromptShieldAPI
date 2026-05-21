import re
from abc import ABC, abstractmethod
from dataclasses import dataclass

from app.models.schemas import Finding, FindingCategory, FindingSeverity


@dataclass(frozen=True)
class DetectorMatch:
    start: int
    end: int
    matched_text: str


class Detector(ABC):
    id: str
    category: FindingCategory
    title: str
    description: str
    severity: FindingSeverity
    pattern: re.Pattern[str]

    @abstractmethod
    def scan(self, text: str) -> list[DetectorMatch]:
        pass

    def _find_matches(self, text: str) -> list[DetectorMatch]:
        return [
            DetectorMatch(start=m.start(), end=m.end(), matched_text=m.group())
            for m in self.pattern.finditer(text)
        ]

    def to_finding(self, match: DetectorMatch) -> Finding:
        preview = self._preview(match.matched_text)
        return Finding(
            id=self.id,
            category=self.category,
            severity=self.severity,
            title=self.title,
            description=self.description,
            matched_text=preview,
            start=match.start,
            end=match.end,
        )

    @staticmethod
    def _preview(text: str, max_len: int = 24) -> str:
        if len(text) <= max_len:
            return text
        return text[:8] + "…" + text[-4:]
