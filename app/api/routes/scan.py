from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends

from app.api.deps import get_pipeline, get_storage
from app.models.schemas import (
    BatchScanRequest,
    BatchScanResponse,
    DocumentScanRequest,
    ScanMode,
    ScanRequest,
    ScanResponse,
)
from app.services.policies import get_policy_config, resolve_policy_id
from app.services.review_webhook import resolve_review_webhook_url
from app.services.scan_pipeline import (
    ScanPipeline,
    ScanSource,
    flatten_segments,
    segments_from_messages,
    segments_from_prompt,
)
from app.services.storage import StorageService
from app.services.webhooks import dispatch_review_webhook

router = APIRouter(prefix="/v1", tags=["Scan"])


def _webhook_url_for_request(request: ScanRequest) -> Optional[str]:
    policy_id = resolve_policy_id(request.policy, request.policy_id)
    policy = get_policy_config(policy_id)
    return resolve_review_webhook_url(request, policy)


def _persist_and_webhook(
    storage: StorageService,
    background: BackgroundTasks,
    response: ScanResponse,
    text: str,
    webhook_url: Optional[str],
) -> None:
    background.add_task(
        storage.save_scan,
        response,
        prompt=text,
        store_prompt=False,
    )
    if webhook_url and response.decision.value == "review":
        preview = text[:500]
        background.add_task(dispatch_review_webhook, webhook_url, response, preview)


@router.post("/scan", response_model=ScanResponse)
async def scan_prompt(
    request: ScanRequest,
    background: BackgroundTasks,
    pipeline: ScanPipeline = Depends(get_pipeline),
    storage: StorageService = Depends(get_storage),
) -> ScanResponse:
    result = pipeline.scan_request(request, source=ScanSource.INPUT)
    if request.messages:
        text = flatten_segments(segments_from_messages(request.messages))
    else:
        text = request.prompt or ""
    _persist_and_webhook(storage, background, result, text, _webhook_url_for_request(request))
    return result


@router.post("/scan/output", response_model=ScanResponse)
async def scan_output(
    request: ScanRequest,
    background: BackgroundTasks,
    pipeline: ScanPipeline = Depends(get_pipeline),
    storage: StorageService = Depends(get_storage),
) -> ScanResponse:
    result = pipeline.scan_request(request, source=ScanSource.OUTPUT)
    text = request.prompt or (
        flatten_segments(segments_from_messages(request.messages))
        if request.messages
        else ""
    )
    _persist_and_webhook(storage, background, result, text, _webhook_url_for_request(request))
    return result


@router.post("/scan/batch", response_model=BatchScanResponse)
async def scan_batch(
    request: BatchScanRequest,
    background: BackgroundTasks,
    pipeline: ScanPipeline = Depends(get_pipeline),
    storage: StorageService = Depends(get_storage),
) -> BatchScanResponse:
    results: list[ScanResponse] = []
    for prompt in request.prompts:
        single = ScanRequest(
            prompt=prompt, redact=request.redact, policy=request.policy, mode=request.mode
        )
        result = pipeline.scan_request(single, source=ScanSource.INPUT)
        background.add_task(storage.save_scan, result, prompt=prompt, store_prompt=False)
        results.append(result)
    return BatchScanResponse(results=results, count=len(results))


@router.post("/scan/document", response_model=ScanResponse)
async def scan_document(
    request: DocumentScanRequest,
    background: BackgroundTasks,
    pipeline: ScanPipeline = Depends(get_pipeline),
    storage: StorageService = Depends(get_storage),
) -> ScanResponse:
    policy_id = request.policy.value if request.policy else "default"
    result = pipeline.scan_document_chunks(
        request.document,
        chunk_size=request.chunk_size,
        policy_id=policy_id,
        mode=request.mode or ScanMode.FAST,
        redact=request.redact,
    )
    background.add_task(
        storage.save_scan, result, prompt=None, store_prompt=False
    )
    return result
