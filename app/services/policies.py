from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from app.models.schemas import PolicyPackId

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"


@dataclass
class PolicyConfig:
    id: str
    name: str
    description: str
    threshold_warn: int = 40
    threshold_block: int = 70
    review_threshold: int = 55
    enable_review: bool = False
    review_webhook_url: Optional[str] = None
    severity_multipliers: dict[str, float] = field(default_factory=dict)
    category_multipliers: dict[str, float] = field(default_factory=dict)
    enabled_categories: Optional[list[str]] = None


def _parse_policy(data: dict[str, Any]) -> PolicyConfig:
    return PolicyConfig(
        id=data["id"],
        name=data.get("name", data["id"]),
        description=data.get("description", ""),
        threshold_warn=int(data.get("threshold_warn", 40)),
        threshold_block=int(data.get("threshold_block", 70)),
        review_threshold=int(data.get("review_threshold", 55)),
        enable_review=bool(data.get("enable_review", False)),
        review_webhook_url=data.get("review_webhook_url") or None,
        severity_multipliers=dict(data.get("severity_multipliers", {})),
        category_multipliers=dict(data.get("category_multipliers", {})),
        enabled_categories=data.get("enabled_categories"),
    )


def _load_policies_from_disk() -> dict[str, PolicyConfig]:
    policies: dict[str, PolicyConfig] = {}
    if not POLICIES_DIR.exists():
        return policies
    for path in sorted(POLICIES_DIR.glob("*.yaml")):
        with path.open(encoding="utf-8") as f:
            data = yaml.safe_load(f)
        if data:
            policy = _parse_policy(data)
            policies[policy.id] = policy
    return policies


_BUILTIN_DEFAULT = PolicyConfig(
    id="default",
    name="Default",
    description="Balanced detection for general-purpose LLM applications.",
)


_POLICY_CACHE: Optional[dict[str, PolicyConfig]] = None


def reload_policies() -> dict[str, PolicyConfig]:
    global _POLICY_CACHE
    loaded = _load_policies_from_disk()
    if "default" not in loaded:
        loaded["default"] = _BUILTIN_DEFAULT
    _POLICY_CACHE = loaded
    return loaded


def register_stored_policy(policy_id: str, yaml_content: str) -> PolicyConfig:
    global _POLICY_CACHE
    if _POLICY_CACHE is None:
        reload_policies()
    assert _POLICY_CACHE is not None
    data = yaml.safe_load(yaml_content) or {}
    data["id"] = policy_id
    policy = _parse_policy(data)
    _POLICY_CACHE[policy_id] = policy
    return policy


def get_policy_config(policy_id: str) -> PolicyConfig:
    global _POLICY_CACHE
    if _POLICY_CACHE is None:
        reload_policies()
    assert _POLICY_CACHE is not None
    return _POLICY_CACHE.get(policy_id, _POLICY_CACHE["default"])


def list_policy_configs() -> list[PolicyConfig]:
    if _POLICY_CACHE is None:
        reload_policies()
    assert _POLICY_CACHE is not None
    return list(_POLICY_CACHE.values())


def resolve_policy_id(
    policy: Optional[PolicyPackId],
    policy_id: Optional[str],
) -> str:
    if policy_id:
        return policy_id
    if policy:
        return policy.value
    return "default"
