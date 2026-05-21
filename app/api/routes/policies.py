from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_storage
from app.models.schemas import (
    PolicyPackInfo,
    StoredPolicyCreate,
    StoredPolicyResponse,
)
from app.services.policies import list_policy_configs, register_stored_policy, reload_policies
from app.services.storage import StorageService

router = APIRouter(prefix="/v1", tags=["Policies"])


@router.get("/policies/packs", response_model=list[PolicyPackInfo])
async def list_policy_packs() -> list[PolicyPackInfo]:
    return [
        PolicyPackInfo(
            id=p.id,
            name=p.name,
            description=p.description,
            enable_review=p.enable_review,
            has_review_webhook=bool(p.review_webhook_url),
        )
        for p in list_policy_configs()
    ]


@router.post("/policies", response_model=StoredPolicyResponse, status_code=201)
async def create_stored_policy(
    body: StoredPolicyCreate,
    storage: StorageService = Depends(get_storage),
) -> StoredPolicyResponse:
    policy_id = storage.save_policy(body.name, body.yaml_content)
    register_stored_policy(policy_id, body.yaml_content)
    row = storage.get_policy(policy_id)
    assert row is not None
    return StoredPolicyResponse(
        id=row["id"],
        name=row["name"],
        yaml_content=row["yaml_content"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )


@router.get("/policies", response_model=list[StoredPolicyResponse])
async def list_stored_policies(
    storage: StorageService = Depends(get_storage),
) -> list[StoredPolicyResponse]:
    rows = storage.list_policies()
    return [
        StoredPolicyResponse(
            id=r["id"],
            name=r["name"],
            yaml_content=r["yaml_content"],
            created_at=datetime.fromisoformat(r["created_at"]),
        )
        for r in rows
    ]


@router.get("/policies/{policy_id}", response_model=StoredPolicyResponse)
async def get_stored_policy(
    policy_id: str,
    storage: StorageService = Depends(get_storage),
) -> StoredPolicyResponse:
    row = storage.get_policy(policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    return StoredPolicyResponse(
        id=row["id"],
        name=row["name"],
        yaml_content=row["yaml_content"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )
