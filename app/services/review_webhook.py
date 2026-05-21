from typing import Optional

from app.core.config import Settings, get_settings
from app.models.schemas import ScanRequest
from app.services.policies import PolicyConfig


def resolve_review_webhook_url(
    request: ScanRequest,
    policy: PolicyConfig,
    settings: Optional[Settings] = None,
) -> Optional[str]:
    """Request override > policy pack > server default (env)."""
    settings = settings or get_settings()
    if request.review_webhook_url:
        return request.review_webhook_url.strip() or None
    if policy.review_webhook_url:
        return policy.review_webhook_url.strip() or None
    default = (settings.default_review_webhook_url or "").strip()
    return default or None
