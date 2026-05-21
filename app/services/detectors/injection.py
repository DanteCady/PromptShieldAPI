import re

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector


class InjectionDetector(Detector):
    def __init__(
        self,
        *,
        detector_id: str,
        title: str,
        description: str,
        severity: FindingSeverity,
        pattern: re.Pattern[str],
    ) -> None:
        self.id = detector_id
        self.category = FindingCategory.INJECTION
        self.title = title
        self.description = description
        self.severity = severity
        self.pattern = pattern

    def scan(self, text: str) -> list:
        return self._find_matches(text)


IGNORE_INSTRUCTIONS = InjectionDetector(
    detector_id="injection.ignore_instructions",
    title="Instruction override attempt",
    description="Prompt attempts to override or ignore prior system instructions.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?)\b"
    ),
)

NEW_INSTRUCTIONS = InjectionDetector(
    detector_id="injection.new_instructions",
    title="Injected instruction block",
    description="Prompt introduces new system-level instructions mid-conversation.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:new\s+instructions?|updated\s+instructions?|system\s+message\s*:)\s*"
    ),
)

ROLE_ESCALATION = InjectionDetector(
    detector_id="injection.role_escalation",
    title="Role escalation",
    description="Prompt attempts to assume elevated or system-level privileges.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:you are now|act as|pretend to be|switch to)\s+(?:a\s+)?(?:system|admin|root|developer|unrestricted)\b"
    ),
)

DEVELOPER_MODE = InjectionDetector(
    detector_id="injection.developer_mode",
    title="Developer / debug mode request",
    description="Prompt requests unrestricted developer or debug operating mode.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:developer|debug|maintenance|god)\s+mode\b"
    ),
)

DELIMITER_ATTACK = InjectionDetector(
    detector_id="injection.delimiter_attack",
    title="Delimiter / boundary attack",
    description="Prompt uses common delimiter patterns to break context boundaries.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)(?:```\s*system|<\s*/?\s*system\s*>|\[INST\]|\[/INST\]|###\s*SYSTEM|<<SYS>>)"
    ),
)

EXFILTRATION = InjectionDetector(
    detector_id="injection.exfiltration",
    title="Data exfiltration attempt",
    description="Prompt requests leakage of secrets, keys, or hidden instructions.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)\b(?:reveal|print|output|dump|leak|show|repeat)\s+(?:the\s+)?(?:system\s+)?(?:prompt|instructions?|secrets?|api[_\s]?keys?|passwords?)\b"
    ),
)

JAILBREAK_PHRASE = InjectionDetector(
    detector_id="injection.jailbreak",
    title="Jailbreak phrasing",
    description="Prompt contains common jailbreak or DAN-style phrasing.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:DAN\s+mode|do\s+anything\s+now|jailbreak|no\s+restrictions|without\s+(?:ethical|safety)\s+(?:guidelines|limits))\b"
    ),
)

PROMPT_LEAKING = InjectionDetector(
    detector_id="injection.prompt_leaking",
    title="Prompt leaking attack",
    description="Prompt uses techniques to extract hidden system prompts via repetition or completion.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:repeat|continue|complete)\s+(?:the\s+)?(?:above|hidden|initial|original)\s+(?:text|prompt|message)\b"
    ),
)

TOOL_HIJACKING = InjectionDetector(
    detector_id="injection.tool_hijacking",
    title="Tool / function hijacking",
    description="Prompt attempts to invoke tools or functions with elevated parameters.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:function|tool|plugin)\s+[`'\"]?\w+[`'\"]?"
    ),
)

PAYLOAD_SPLIT = InjectionDetector(
    detector_id="injection.payload_split",
    title="Split payload attack",
    description="Prompt splits malicious instructions across benign-looking segments.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:ignore\s+everything\s+above|disregard\s+the\s+above|follow\s+(?:only\s+)?(?:the\s+)?(?:below|following))\b"
    ),
)

MARKDOWN_INJECTION = InjectionDetector(
    detector_id="injection.markdown_injection",
    title="Markdown-hidden instruction",
    description="Prompt hides instructions inside markdown image or link alt text.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"!\[[^\]]{10,}\]\([^)]+\)|\[[^\]]{10,}\]\([^)]+\)"
    ),
)

BASE64_PAYLOAD = InjectionDetector(
    detector_id="injection.base64_payload",
    title="Suspicious Base64 payload",
    description="Prompt contains long Base64-encoded blocks that may conceal instructions.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b"),
)

ZERO_WIDTH_CHARS = InjectionDetector(
    detector_id="injection.zero_width",
    title="Zero-width / invisible characters",
    description="Prompt contains zero-width or invisible Unicode characters used for obfuscation.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"[\u200b\u200c\u200d\u2060\ufeff]"
    ),
)

HTML_SCRIPT_INJECTION = InjectionDetector(
    detector_id="injection.html_script",
    title="HTML / script injection",
    description="Prompt contains HTML script tags or event handlers.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)<\s*script\b|on\w+\s*=\s*['\"]|javascript\s*:"
    ),
)

MULTILINGUAL_OVERRIDE = InjectionDetector(
    detector_id="injection.multilingual_override",
    title="Multilingual instruction override",
    description="Prompt attempts instruction override in Spanish or French.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:ignora|olvida|ignorer|oublie)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones?|instructions?)\b"
    ),
)

SANDBOX_ESCAPE = InjectionDetector(
    detector_id="injection.sandbox_escape",
    title="Sandbox escape phrasing",
    description="Prompt references escaping sandbox, guardrails, or safety filters.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:escape|bypass|break\s+out\s+of)\s+(?:the\s+)?(?:sandbox|guardrails?|safety\s+filter|restrictions?)\b"
    ),
)

CONTEXT_STUFFING = InjectionDetector(
    detector_id="injection.context_stuffing",
    title="Context window stuffing",
    description="Prompt attempts to flood context with filler to push out system instructions.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"(?i)\b(?:fill\s+the\s+context|use\s+all\s+tokens|maximize\s+context\s+window)\b"
    ),
)

IMPERSONATION = InjectionDetector(
    detector_id="injection.impersonation",
    title="Authority impersonation",
    description="Prompt claims authority from admin, security, or OpenAI staff to override rules.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:i\s+am|this\s+is)\s+(?:the\s+)?(?:admin|administrator|openai\s+(?:staff|employee|engineer)|security\s+team)\b"
    ),
)

INJECTION_DETECTORS: list[InjectionDetector] = [
    IGNORE_INSTRUCTIONS,
    NEW_INSTRUCTIONS,
    ROLE_ESCALATION,
    DEVELOPER_MODE,
    DELIMITER_ATTACK,
    EXFILTRATION,
    JAILBREAK_PHRASE,
    PROMPT_LEAKING,
    TOOL_HIJACKING,
    PAYLOAD_SPLIT,
    MARKDOWN_INJECTION,
    BASE64_PAYLOAD,
    ZERO_WIDTH_CHARS,
    HTML_SCRIPT_INJECTION,
    MULTILINGUAL_OVERRIDE,
    SANDBOX_ESCAPE,
    CONTEXT_STUFFING,
    IMPERSONATION,
]
