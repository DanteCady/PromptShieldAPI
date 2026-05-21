from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_storage
from app.core.config import get_settings
from app.models.schemas import EvidenceReport
from app.services.storage import StorageService

router = APIRouter(prefix="/v1", tags=["Reports"])


@router.get("/reports/evidence", response_model=EvidenceReport)
async def evidence_report(
    from_date: Optional[datetime] = Query(None, alias="from"),
    to_date: Optional[datetime] = Query(None, alias="to"),
    storage: StorageService = Depends(get_storage),
) -> EvidenceReport:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    start = from_date or now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = to_date or now
    data = storage.evidence_report(start, end)
    return EvidenceReport(**data)
