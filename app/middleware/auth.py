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

        if request.url.path in PUBLIC_PATHS:
            return await call_next(request)

        if settings.rapidapi_proxy_secret:
            proxy_secret = request.headers.get("X-RapidAPI-Proxy-Secret")
            if proxy_secret == settings.rapidapi_proxy_secret:
                return await call_next(request)

        if not settings.require_api_key:
            return await call_next(request)

        provided = request.headers.get("X-API-Key") or request.headers.get(
            "X-RapidAPI-Key"
        )
        if settings.api_key and provided == settings.api_key:
            return await call_next(request)

        return JSONResponse(
            status_code=401,
            content={
                "detail": (
                    "Invalid or missing credentials. Use X-API-Key for direct access "
                    "or call via RapidAPI."
                )
            },
        )
