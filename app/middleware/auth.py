from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import get_settings

PUBLIC_PATHS = {"/health", "/docs", "/redoc", "/openapi.json"}


class ApiKeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        settings = get_settings()
        if not settings.require_api_key:
            return await call_next(request)

        if request.url.path in PUBLIC_PATHS:
            return await call_next(request)

        provided = request.headers.get("X-API-Key") or request.headers.get(
            "X-RapidAPI-Key"
        )
        if not settings.api_key or provided != settings.api_key:
            return JSONResponse(
                status_code=401,
                content={
                    "detail": "Invalid or missing API key. Provide X-API-Key header."
                },
            )

        return await call_next(request)
