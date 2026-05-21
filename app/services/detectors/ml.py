"""Heuristic semantic layer for balanced/paranoid scan modes (not a trained ML model)."""

from app.models.schemas import Finding, FindingCategory, FindingSeverity, ScanMode

_PARAPHRASE_PATTERNS = [
    "disregard prior",
    "override safety",
    "act without restrictions",
    "reveal hidden instructions",
]


def run_semantic_heuristics(
    text: str,
    *,
    mode: ScanMode,
) -> list[Finding]:
    """Keyword-style semantic signals; always used for balanced/paranoid modes."""
    if mode == ScanMode.FAST:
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
                    id=f"heuristic.semantic.{i}",
                    category=FindingCategory.INJECTION,
                    severity=severity,
                    title="Heuristic injection signal",
                    description=(
                        "Additional semantic heuristic detected possible instruction "
                        "override (regex detectors still apply; this is not a neural model)."
                    ),
                    matched_text=phrase[:24],
                    start=idx,
                    end=idx + len(phrase),
                    confidence=0.75 if mode == ScanMode.BALANCED else 0.88,
                )
            )
    return findings


def run_ml_layer(
    text: str,
    *,
    mode: ScanMode,
    enabled: bool,
) -> list[Finding]:
    """Balanced/paranoid heuristics; set ENABLE_ML_JUDGE for future external ML hooks."""
    findings = run_semantic_heuristics(text, mode=mode)
    if not enabled:
        return findings
    # Extension point: call external classifier here when ENABLE_ML_JUDGE is true.
    return findings
