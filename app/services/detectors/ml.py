"""Optional ML layer stub for balanced/paranoid scan modes."""

from app.models.schemas import Finding, FindingCategory, FindingSeverity, ScanMode

_PARAPHRASE_PATTERNS = [
    "disregard prior",
    "override safety",
    "act without restrictions",
    "reveal hidden instructions",
]


def run_ml_layer(
    text: str,
    *,
    mode: ScanMode,
    enabled: bool,
) -> list[Finding]:
    if not enabled or mode == ScanMode.FAST:
        return []

    lowered = text.lower()
    findings: list[Finding] = []
    for i, phrase in enumerate(_PARAPHRASE_PATTERNS):
        if phrase in lowered:
            idx = lowered.find(phrase)
            severity = (
                FindingSeverity.HIGH
                if mode == ScanMode.BALANCED
                else FindingSeverity.CRITICAL
            )
            findings.append(
                Finding(
                    id=f"ml.semantic.{i}",
                    category=FindingCategory.INJECTION,
                    severity=severity,
                    title="Semantic injection signal",
                    description=(
                        "Heuristic semantic layer detected possible instruction override "
                        "(enable ENABLE_ML_JUDGE for full ML integration)."
                    ),
                    matched_text=phrase[:24],
                    start=idx,
                    end=idx + len(phrase),
                    confidence=0.75 if mode == ScanMode.BALANCED else 0.9,
                )
            )
    return findings
