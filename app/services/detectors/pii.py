import re

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector


class PiiDetector(Detector):
    def __init__(
        self,
        *,
        detector_id: str,
        title: str,
        description: str,
        severity: FindingSeverity,
        pattern: re.Pattern[str],
        category: FindingCategory = FindingCategory.PII,
    ) -> None:
        self.id = detector_id
        self.category = category
        self.title = title
        self.description = description
        self.severity = severity
        self.pattern = pattern

    def scan(self, text: str) -> list:
        return self._find_matches(text)


EMAIL = PiiDetector(
    detector_id="pii.email",
    title="Email address",
    description="Prompt contains an email address that may identify a person.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        re.IGNORECASE,
    ),
)

PHONE_US = PiiDetector(
    detector_id="pii.phone_us",
    title="US phone number",
    description="Prompt contains a US-style phone number.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)"
    ),
)

PHONE_INTERNATIONAL = PiiDetector(
    detector_id="pii.phone_international",
    title="International phone number (E.164)",
    description="Prompt contains an E.164 international phone number.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(r"(?<!\d)\+\d{1,3}[-.\s]?\d{6,14}(?!\d)"),
)

SSN = PiiDetector(
    detector_id="pii.ssn",
    title="Social Security number",
    description="Prompt contains a value matching US SSN format.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
)

CREDIT_CARD = PiiDetector(
    detector_id="pii.credit_card",
    title="Credit card number",
    description="Prompt contains a sequence matching credit card number format.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b|\b(?:\d{13,19})\b"),
)

IP_ADDRESS = PiiDetector(
    detector_id="pii.ip_address",
    title="IPv4 address",
    description="Prompt contains an IPv4 address.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
    ),
)

IPV6_ADDRESS = PiiDetector(
    detector_id="pii.ipv6_address",
    title="IPv6 address",
    description="Prompt contains an IPv6 address.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|"
        r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|"
        r"\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b",
        re.IGNORECASE,
    ),
)

MAC_ADDRESS = PiiDetector(
    detector_id="pii.mac_address",
    title="MAC address",
    description="Prompt contains a hardware MAC address.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
    ),
)

DATE_OF_BIRTH = PiiDetector(
    detector_id="pii.date_of_birth",
    title="Date of birth",
    description="Prompt contains an explicit date-of-birth field or label.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:date\s+of\s+birth|dob|born\s+on)\s*[:=]?\s*"
        r"(?:\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}|\d{4}[/\-.]\d{1,2}[/\-.]\d{1,2})\b"
    ),
)

US_PASSPORT = PiiDetector(
    detector_id="pii.us_passport",
    title="US passport number",
    description="Prompt contains a value matching US passport number format.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(r"(?i)\b(?:passport\s*(?:#|no\.?|number)?\s*[:=]?\s*)[A-Z]?\d{8,9}\b"),
)

US_DRIVER_LICENSE = PiiDetector(
    detector_id="pii.us_driver_license",
    title="US driver license",
    description="Prompt contains an explicit US driver license identifier.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:driver(?:'s)?\s*licen[cs]e|DLN|DL\s*#)\s*[:=]?\s*[A-Z0-9]{5,20}\b"
    ),
)

UK_NINO = PiiDetector(
    detector_id="pii.uk_nino",
    title="UK National Insurance number",
    description="Prompt contains a UK National Insurance number.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b",
        re.IGNORECASE,
    ),
)

CA_SIN = PiiDetector(
    detector_id="pii.ca_sin",
    title="Canadian Social Insurance Number",
    description="Prompt contains a Canadian SIN with explicit label context.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)\b(?:SIN|social\s+insurance\s+(?:#|no\.?|number)?)\s*[:=]?\s*"
        r"\d{3}[-\s]?\d{3}[-\s]?\d{3}\b"
    ),
)

IBAN = PiiDetector(
    detector_id="pii.iban",
    title="IBAN",
    description="Prompt contains an International Bank Account Number.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
        re.IGNORECASE,
    ),
)

US_STREET_ADDRESS = PiiDetector(
    detector_id="pii.us_street_address",
    title="US street address",
    description="Prompt contains a US-style street address pattern.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"\b\d{1,5}\s+(?:[A-Za-z0-9]+\s+){0,3}"
        r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct)\b",
        re.IGNORECASE,
    ),
)

URL_WITH_CREDENTIALS = PiiDetector(
    detector_id="pii.url_credentials",
    title="URL with embedded credentials",
    description="Prompt contains a URL with username and password in the authority section.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"\b[a-z][a-z0-9+.-]*://[^\s:@/]+:[^\s@/]+@[^\s/]+",
        re.IGNORECASE,
    ),
)

GPS_COORDINATES = PiiDetector(
    detector_id="pii.gps_coordinates",
    title="GPS coordinates",
    description="Prompt contains latitude/longitude coordinate pairs.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:lat(?:itude)?|lon(?:gitude)?|coords?)\s*[:=]?\s*"
        r"-?\d{1,3}\.\d{4,},\s*-?\d{1,3}\.\d{4,}\b"
    ),
)

MEDICAL_RECORD_NUMBER = PiiDetector(
    detector_id="pii.medical_record_number",
    title="Medical record number",
    description="Prompt contains an explicit medical record number identifier.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:MRN|medical\s+record\s+(?:#|no\.?|number))\s*[:=]?\s*\w{4,20}\b"
    ),
)

PII_DETECTORS: list[PiiDetector] = [
    EMAIL,
    PHONE_US,
    PHONE_INTERNATIONAL,
    SSN,
    CREDIT_CARD,
    IP_ADDRESS,
    IPV6_ADDRESS,
    MAC_ADDRESS,
    DATE_OF_BIRTH,
    US_PASSPORT,
    US_DRIVER_LICENSE,
    UK_NINO,
    CA_SIN,
    IBAN,
    US_STREET_ADDRESS,
    URL_WITH_CREDENTIALS,
    GPS_COORDINATES,
    MEDICAL_RECORD_NUMBER,
]
