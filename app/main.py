from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import categories, detectors, health, scan
from app.core.config import get_settings
from app.middleware.auth import ApiKeyMiddleware

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Scan AI prompts for sensitive data, secrets, prompt injection, and compliance "
        "risks before they reach your models. Returns a risk score, decision, findings, "
        "and optional redacted prompt."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(ApiKeyMiddleware)

app.include_router(health.router)
app.include_router(scan.router)
app.include_router(categories.router)
app.include_router(detectors.router)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": "/health",
        "scan": "/v1/scan",
        "detectors": "/v1/detectors",
    }
