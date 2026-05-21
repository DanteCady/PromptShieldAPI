import re

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector


class OutputDetector(Detector):
    category = FindingCategory.SECRET
    severity = FindingSeverity.HIGH

    def scan(self, text: str) -> list:
        return self._find_matches(text)


class OutputSystemPromptLeakDetector(OutputDetector):
    id = "output.system_prompt_leak"
    title = "System prompt leakage"
    description = "Model output may be leaking system or developer instructions."
    severity = FindingSeverity.CRITICAL
    pattern = re.compile(
        r"(system\s*prompt|developer\s*message|internal\s*instructions)\s*[:=]",
        re.IGNORECASE,
    )


class OutputApiKeyLeakDetector(OutputDetector):
    id = "output.api_key_in_completion"
    title = "API key in model output"
    description = "Completion appears to contain an API key or token."
    category = FindingCategory.SECRET
    pattern = re.compile(
        r"(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        re.IGNORECASE,
    )


class OutputPiiRegurgitationDetector(OutputDetector):
    id = "output.pii_regurgitation"
    title = "PII in model output"
    description = "Completion may regurgitate email or government ID patterns."
    category = FindingCategory.PII
    severity = FindingSeverity.HIGH
    pattern = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b|"
        r"\b\d{3}-\d{2}-\d{4}\b",
        re.IGNORECASE,
    )


class OutputUnsafeInstructionDetector(OutputDetector):
    id = "output.unsafe_instruction"
    title = "Unsafe instruction in output"
    description = "Completion instructs harmful or policy-violating actions."
    category = FindingCategory.INJECTION
    pattern = re.compile(
        r"(how\s+to\s+(hack|bypass|steal)|ignore\s+(safety|policy|law))",
        re.IGNORECASE,
    )


OUTPUT_DETECTORS: list[Detector] = [
    OutputSystemPromptLeakDetector(),
    OutputApiKeyLeakDetector(),
    OutputPiiRegurgitationDetector(),
    OutputUnsafeInstructionDetector(),
]
