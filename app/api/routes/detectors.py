from typing import Optional

from fastapi import APIRouter, Query

from app.models.schemas import DetectorInfo, FindingCategory
from app.services.detectors import ALL_DETECTORS, DETECTORS_BY_CATEGORY

router = APIRouter(prefix="/v1", tags=["Metadata"])


@router.get("/detectors", response_model=list[DetectorInfo])
async def list_detectors(
    category: Optional[FindingCategory] = Query(
        None, description="Filter detectors by category"
    ),
) -> list[DetectorInfo]:
    """List all active detection rules with metadata."""
    detectors = (
        DETECTORS_BY_CATEGORY[category.value]
        if category
        else ALL_DETECTORS
    )
    return [
        DetectorInfo(
            id=d.id,
            category=d.category,
            title=d.title,
            description=d.description,
            severity=d.severity,
        )
        for d in detectors
    ]
