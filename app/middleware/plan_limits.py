import json
import os
from typing import Optional

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import get_settings

BILLABLE_PREFIXES = (
    "/v1/scan",
    "/v1/scan/output",
    "/v1/scan/batch",
    "/v1/scan/document",
)

TIER_ORDER = ["basic", "pro", "ultra", "mega", "enterprise"]


def _tier_index(tier: str) -> int:
    try:
        return TIER_ORDER.index(tier.lower())
    except ValueError:
        return 0


def resolve_tier(request: Request) -> str:
    header_tier = request.headers.get("X-RapidAPI-Subscription-Tier")
    if header_tier:
        return header_tier.lower()
    proxy_tier = request.headers.get("X-RapidAPI-Subscription")
    if proxy_tier:
        return proxy_tier.lower()
    env_map = os.environ.get("RAPIDAPI_TIER_MAP", "")
    if env_map:
        try:
            mapping = json.loads(env_map)
            key = request.headers.get("X-RapidAPI-User") or ""
            if key in mapping:
                return mapping[key].lower()
        except json.JSONDecodeError:
            pass
    api_key = request.headers.get("X-API-Key") or ""
    if api_key and api_key == get_settings().api_key:
        return "enterprise"
    return "basic"


class PlanLimitsMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        if not any(path.startswith(p) for p in BILLABLE_PREFIXES):
            return await call_next(request)

        if request.method != "POST":
            return await call_next(request)

        tier = resolve_tier(request)
        request.state.tier = tier
        settings = get_settings()

        body: Optional[dict] = None
        if request.headers.get("content-type", "").startswith("application/json"):
            try:
                raw = await request.body()
                if raw:
                    body = json.loads(raw)

                    async def receive():
                        return {"type": "http.request", "body": raw}

                    request._receive = receive  # type: ignore[attr-defined]
            except json.JSONDecodeError:
                body = None

        if body is None:
            return await call_next(request)

        def deny(feature: str, min_tier: str) -> JSONResponse:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": f"Feature '{feature}' requires {min_tier} plan or higher.",
                    "upgrade_required": True,
                    "feature": feature,
                },
            )

        if path.endswith("/output") and _tier_index(tier) < _tier_index("ultra"):
            return deny("output_scan", "ultra")

        if path.endswith("/batch"):
            max_batch = {
                "basic": settings.max_batch_size_basic,
                "pro": settings.max_batch_size_pro,
                "ultra": settings.max_batch_size_ultra,
                "mega": settings.max_batch_size_mega,
                "enterprise": settings.max_batch_size_mega,
            }.get(tier, settings.max_batch_size_basic)
            prompts = body.get("prompts") or []
            if len(prompts) > max_batch:
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": f"Batch size {len(prompts)} exceeds plan limit ({max_batch}).",
                        "upgrade_required": True,
                        "feature": "batch_scan",
                    },
                )
            if _tier_index(tier) < _tier_index("ultra") and len(prompts) > 1:
                return deny("batch_scan", "ultra")

        if path.endswith("/document") and _tier_index(tier) < _tier_index("mega"):
            return deny("document_scan", "mega")

        policy = body.get("policy") or body.get("policy_id")
        if policy and policy != "default" and _tier_index(tier) < _tier_index("pro"):
            return deny("policy_packs", "pro")

        custom = body.get("custom_block") or body.get("custom_allow")
        if custom and _tier_index(tier) < _tier_index("pro"):
            return deny("custom_rules", "pro")

        if body.get("messages") and _tier_index(tier) < _tier_index("ultra"):
            return deny("messages", "ultra")

        mode = body.get("mode", "fast")
        if mode == "balanced" and _tier_index(tier) < _tier_index("ultra"):
            return deny("mode_balanced", "ultra")
        if mode == "paranoid" and _tier_index(tier) < _tier_index("mega"):
            return deny("mode_paranoid", "mega")

        text_len = len(body.get("prompt") or "")
        if body.get("messages"):
            text_len = sum(len(m.get("content", "")) for m in body["messages"])
        if body.get("document"):
            text_len = len(body["document"])
        if body.get("prompts"):
            text_len = max(len(p) for p in body["prompts"])

        max_len = {
            "basic": settings.max_prompt_length_basic,
            "pro": settings.max_prompt_length_pro,
            "ultra": settings.max_prompt_length_ultra,
            "mega": settings.max_prompt_length_mega,
            "enterprise": settings.max_prompt_length_mega,
        }.get(tier, settings.max_prompt_length_basic)

        if text_len > max_len:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": f"Content length {text_len} exceeds plan limit ({max_len}).",
                    "upgrade_required": True,
                    "feature": "content_length",
                },
            )

        if custom:
            total = len(body.get("custom_block") or []) + len(
                body.get("custom_allow") or []
            )
            if total > settings.max_custom_rules:
                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": f"At most {settings.max_custom_rules} custom rules allowed."
                    },
                )

        return await call_next(request)
