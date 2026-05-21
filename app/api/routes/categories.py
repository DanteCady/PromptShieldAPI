from fastapi import APIRouter

from app.models.schemas import CategoryInfo, FindingCategory
from app.services.detectors import DETECTORS_BY_CATEGORY

router = APIRouter(prefix="/v1", tags=["Metadata"])

CATEGORY_META: dict[FindingCategory, tuple[str, str]] = {
    FindingCategory.PII: (
        "Personally Identifiable Information",
        "Detects emails, phones, government IDs, financial identifiers, addresses, and network identifiers.",
    ),
    FindingCategory.SECRET: (
        "Secrets & Credentials",
        "Detects API keys, cloud tokens, database URLs, passwords, JWTs, and private keys across major providers.",
    ),
    FindingCategory.INJECTION: (
        "Prompt Injection",
        "Detects instruction override, jailbreaks, delimiter attacks, tool hijacking, and obfuscation techniques.",
    ),
    FindingCategory.COMPLIANCE: (
        "Compliance Risk",
        "Detects HIPAA, PCI, GDPR, COPPA, CCPA, FERPA, SOX, AML/KYC, BIPA, EU AI Act, and related regulatory context.",
    ),
}


@router.get("/categories", response_model=list[CategoryInfo])
async def list_categories() -> list[CategoryInfo]:
    """List detection categories and how many rules are active in each."""
    result: list[CategoryInfo] = []
    for category, (name, description) in CATEGORY_META.items():
        detectors = DETECTORS_BY_CATEGORY[category.value]
        result.append(
            CategoryInfo(
                id=category,
                name=name,
                description=description,
                detectors_count=len(detectors),
            )
        )
    return result
