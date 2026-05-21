import hashlib
import hmac
import json
from datetime import datetime, timezone

import httpx

from app.core.config import get_settings
from app.models.schemas import ScanResponse, WebhookPayload


async def dispatch_review_webhook(
    url: str,
    response: ScanResponse,
    preview: str,
) -> bool:
    settings = get_settings()
    payload = WebhookPayload(
        scan_id=response.scan_id,
        decision=response.decision,
        risk_score=response.risk_score,
        policy_id=response.policy_id,
        preview=preview[:500],
        timestamp=datetime.now(timezone.utc),
    )
    body = payload.model_dump_json()
    headers = {"Content-Type": "application/json"}
    if settings.webhook_signing_secret:
        sig = hmac.new(
            settings.webhook_signing_secret.encode(),
            body.encode(),
            hashlib.sha256,
        ).hexdigest()
        headers["X-PromptShield-Signature"] = sig

    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(url, content=body, headers=headers)
        return resp.is_success
