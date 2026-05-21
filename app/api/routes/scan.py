from fastapi import APIRouter, Depends

from app.api.deps import get_scanner
from app.models.schemas import ScanRequest, ScanResponse
from app.services.scanner import PromptScanner

router = APIRouter(prefix="/v1", tags=["Scan"])


@router.post("/scan", response_model=ScanResponse)
async def scan_prompt(
    request: ScanRequest,
    scanner: PromptScanner = Depends(get_scanner),
) -> ScanResponse:
    """
    Scan a prompt for sensitive data, secrets, injection attempts, and compliance risks.

    Returns a risk score (0–100), decision (`allow` | `warn` | `block`), structured findings,
    and an optional redacted prompt.
    """
    return scanner.scan(request)
