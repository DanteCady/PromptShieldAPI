from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import categories, detectors, feedback, health, policies, reports, scan
from app.core.config import get_settings
from app.middleware.auth import ApiKeyMiddleware
from app.middleware.plan_limits import PlanLimitsMiddleware
from app.services.policies import reload_policies

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    reload_policies()
    yield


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
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(PlanLimitsMiddleware)
app.add_middleware(ApiKeyMiddleware)

app.include_router(health.router)
app.include_router(scan.router)
app.include_router(categories.router)
app.include_router(detectors.router)
app.include_router(feedback.router)
app.include_router(policies.router)
app.include_router(reports.router)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "rules_version": settings.rules_version,
        "docs": "/docs",
        "health": "/health",
        "scan": "/v1/scan",
        "scan_output": "/v1/scan/output",
        "scan_batch": "/v1/scan/batch",
        "scan_document": "/v1/scan/document",
        "detectors": "/v1/detectors",
        "policy_packs": "/v1/policies/packs",
    }
