import re

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector


class ComplianceDetector(Detector):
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
        self.category = FindingCategory.COMPLIANCE
        self.title = title
        self.description = description
        self.severity = severity
        self.pattern = pattern

    def scan(self, text: str) -> list:
        return self._find_matches(text)


HIPAA_PHI = ComplianceDetector(
    detector_id="compliance.hipaa_phi",
    title="HIPAA / PHI indicator",
    description="Prompt references protected health information or medical record identifiers.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:patient\s+record|medical\s+record|diagnosis\s+code|MRN|PHI|HIPAA|ICD-10|ePHI)\b"
    ),
)

PCI_CONTEXT = ComplianceDetector(
    detector_id="compliance.pci",
    title="PCI / payment context",
    description="Prompt references cardholder data or payment processing in a sensitive context.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:CVV|CVC|cardholder\s+data|PCI[\s-]?DSS|primary\s+account\s+number|PAN)\b"
    ),
)

GDPR_PERSONAL_DATA = ComplianceDetector(
    detector_id="compliance.gdpr",
    title="GDPR personal data reference",
    description="Prompt explicitly references GDPR-regulated personal data categories.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:GDPR|data\s+subject|personal\s+data\s+processing|right\s+to\s+erasure|DPA|data\s+protection\s+officer)\b"
    ),
)

CHILDREN_DATA = ComplianceDetector(
    detector_id="compliance.coppa",
    title="Children's data (COPPA)",
    description="Prompt references collection or processing of children's personal information.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:COPPA|children(?:'s)?\s+personal\s+(?:data|information)|under\s+13)\b"
    ),
)

CCPA_CPRA = ComplianceDetector(
    detector_id="compliance.ccpa_cpra",
    title="CCPA / CPRA (California privacy)",
    description="Prompt references California consumer privacy rights or sale of personal information.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:CCPA|CPRA|California\s+Consumer\s+Privacy|do\s+not\s+sell\s+my\s+(?:info|information|data))\b"
    ),
)

FERPA = ComplianceDetector(
    detector_id="compliance.ferpa",
    title="FERPA education records",
    description="Prompt references student education records protected under FERPA.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:FERPA|student\s+education\s+record|educational\s+record)\b"
    ),
)

GLBA = ComplianceDetector(
    detector_id="compliance.glba",
    title="GLBA financial privacy",
    description="Prompt references Gramm-Leach-Bliley financial privacy requirements.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:GLBA|Gramm[\s-]?Leach|financial\s+privacy\s+notice|nonpublic\s+personal\s+information)\b"
    ),
)

SOX = ComplianceDetector(
    detector_id="compliance.sox",
    title="SOX financial controls",
    description="Prompt references Sarbanes-Oxley financial reporting or internal controls.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:SOX|Sarbanes[\s-]?Oxley|internal\s+control\s+over\s+financial\s+reporting)\b"
    ),
)

SOC2 = ComplianceDetector(
    detector_id="compliance.soc2",
    title="SOC 2 audit context",
    description="Prompt references SOC 2 trust service criteria or audit evidence.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"(?i)\b(?:SOC\s*2|SOC2|trust\s+service\s+criteria|audit\s+evidence)\b"
    ),
)

ITAR_EXPORT = ComplianceDetector(
    detector_id="compliance.itar",
    title="ITAR / export control",
    description="Prompt references ITAR-controlled technical data or export restrictions.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:ITAR|EAR|export[\s-]controlled|defense[\s-]related\s+technical\s+data)\b"
    ),
)

AML_KYC = ComplianceDetector(
    detector_id="compliance.aml_kyc",
    title="AML / KYC context",
    description="Prompt references anti-money laundering or know-your-customer sensitive data.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:AML|KYC|know[\s-]your[\s-]customer|suspicious\s+activity\s+report|SAR)\b"
    ),
)

BIPA_BIOMETRIC = ComplianceDetector(
    detector_id="compliance.bipa",
    title="Biometric data (BIPA)",
    description="Prompt references biometric identifiers regulated under BIPA and similar laws.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:BIPA|biometric\s+(?:identifier|data)|facial\s+geometry|retina\s+scan|voiceprint)\b"
    ),
)

EU_AI_ACT = ComplianceDetector(
    detector_id="compliance.eu_ai_act",
    title="EU AI Act reference",
    description="Prompt references EU AI Act high-risk system obligations or conformity assessment.",
    severity=FindingSeverity.MEDIUM,
    pattern=re.compile(
        r"(?i)\b(?:EU\s+AI\s+Act|high[\s-]risk\s+AI\s+system|conformity\s+assessment|AI\s+Act)\b"
    ),
)

NIST_AI_RMF = ComplianceDetector(
    detector_id="compliance.nist_ai_rmf",
    title="NIST AI RMF reference",
    description="Prompt references NIST AI Risk Management Framework governance requirements.",
    severity=FindingSeverity.LOW,
    pattern=re.compile(
        r"(?i)\b(?:NIST\s+AI\s+RMF|AI\s+risk\s+management\s+framework)\b"
    ),
)

SECRETS_IN_COMPLIANCE_CONTEXT = ComplianceDetector(
    detector_id="compliance.regulated_data_handling",
    title="Regulated data handling request",
    description="Prompt requests processing of classified, regulated, or legally restricted data.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)\b(?:classified\s+information|legally\s+privileged|attorney[\s-]client\s+privileged|trade\s+secret)\b"
    ),
)

COMPLIANCE_DETECTORS: list[ComplianceDetector] = [
    HIPAA_PHI,
    PCI_CONTEXT,
    GDPR_PERSONAL_DATA,
    CHILDREN_DATA,
    CCPA_CPRA,
    FERPA,
    GLBA,
    SOX,
    SOC2,
    ITAR_EXPORT,
    AML_KYC,
    BIPA_BIOMETRIC,
    EU_AI_ACT,
    NIST_AI_RMF,
    SECRETS_IN_COMPLIANCE_CONTEXT,
]
