from app.services.detectors.base import Detector, DetectorMatch
from app.services.detectors.compliance import COMPLIANCE_DETECTORS, ComplianceDetector
from app.services.detectors.injection import INJECTION_DETECTORS, InjectionDetector
from app.services.detectors.output import OUTPUT_DETECTORS
from app.services.detectors.pii import PII_DETECTORS, PiiDetector
from app.services.detectors.secrets import SECRETS_DETECTORS, SecretsDetector

ALL_DETECTORS: list[Detector] = (
    PII_DETECTORS + SECRETS_DETECTORS + INJECTION_DETECTORS + COMPLIANCE_DETECTORS
)

DETECTORS_BY_CATEGORY = {
    "pii": PII_DETECTORS,
    "secret": SECRETS_DETECTORS,
    "injection": INJECTION_DETECTORS,
    "compliance": COMPLIANCE_DETECTORS,
}

__all__ = [
    "ALL_DETECTORS",
    "COMPLIANCE_DETECTORS",
    "DETECTORS_BY_CATEGORY",
    "INJECTION_DETECTORS",
    "OUTPUT_DETECTORS",
    "PII_DETECTORS",
    "SECRETS_DETECTORS",
    "ComplianceDetector",
    "Detector",
    "DetectorMatch",
    "InjectionDetector",
    "PiiDetector",
    "SecretsDetector",
]
