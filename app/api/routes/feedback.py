from fastapi import APIRouter, Depends

from app.api.deps import get_storage
from app.models.schemas import FeedbackRequest, FeedbackResponse
from app.services.storage import StorageService

router = APIRouter(prefix="/v1", tags=["Feedback"])


@router.post("/feedback", response_model=FeedbackResponse, status_code=202)
async def submit_feedback(
    request: FeedbackRequest,
    storage: StorageService = Depends(get_storage),
) -> FeedbackResponse:
    feedback_id = storage.save_feedback(
        request.scan_id,
        request.finding_id,
        request.false_positive,
        request.comment,
    )
    return FeedbackResponse(status="accepted", feedback_id=feedback_id)
