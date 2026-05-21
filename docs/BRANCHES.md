# Feature branch map (north-star roadmap)

Each `feat/*` branch holds **one focused commit** merged into `main` in dependency order. Use these branches for fixes, review, and cherry-picks without touching unrelated features.

**Reference:** `integration/north-star-v2` — full implementation in a single commit.

## Workflow

```bash
# Fix a single feature
git checkout feat/policy-packs
# edit, commit, then merge or cherry-pick into main

# Re-run branch creation after resetting main to origin (optional)
./scripts/create_feature_branches.sh
```

## Phase 0

| Branch | Goal | Key paths |
|--------|------|-----------|
| `feat/scan-engine-v2` | Shared `ScanPipeline` | `app/services/scan_pipeline.py`, `app/services/scanner.py` |

## Phase 1 — RapidAPI

| Branch | Goal | Key paths |
|--------|------|-----------|
| `feat/scan-response-v2` | `recommended_action`, `rules_version`, `latency_ms` | `app/models/schemas.py`, `app/core/config.py`, `app/api/routes/scan.py` |
| `feat/policy-packs` | Industry YAML packs | `app/policies/`, `app/services/policies.py` |
| `feat/messages-envelope` | `messages[]` + `context_role` | `tests/test_pipeline.py` (pipeline already supports roles) |
| `feat/output-scan` | `POST /v1/scan/output` | `app/services/detectors/output.py` |
| `feat/custom-inline-rules` | `custom_block` / `custom_allow` | `app/services/detectors/custom.py` |
| `feat/batch-scan` | `POST /v1/scan/batch` | `BatchScanRequest` in schemas + batch handler in `scan.py` (merged with response-v2 routes) |
| `feat/feedback-api` | `POST /v1/feedback` | `app/api/routes/feedback.py`, `app/services/storage.py` |
| `feat/plan-gating` | RapidAPI tier limits | `app/middleware/plan_limits.py`, `docs/rapidapi-docs.md` |

## Phase 2

| Branch | Goal | Key paths |
|--------|------|-----------|
| `feat/scan-modes` | `fast` / `balanced` / `paranoid` | `app/services/detectors/ml.py` |
| `feat/context-aware-scoring` | Role-weighted risk | `app/services/scan_pipeline.py` |
| `feat/document-scan` | `POST /v1/scan/document` | `app/api/routes/scan.py` |
| `feat/rules-versioning` | Semver + changelog | `docs/rules-changelog.md`, `scripts/update_threat_intel.py` |
| `feat/hybrid-detection` | ML layer flag | `ENABLE_ML_JUDGE`, `ml.py` |

## Phase 3

| Branch | Goal | Key paths |
|--------|------|-----------|
| `feat/scan-persistence` | SQLite scan metadata | `app/services/storage.py` |
| `feat/compliance-evidence` | Evidence export | `app/api/routes/reports.py` |
| `feat/policy-as-code` | Stored policies CRUD | `app/api/routes/policies.py` |
| `feat/webhook-review` | Review webhooks | `app/services/webhooks.py` |
| `feat/threat-intel-feed` | Rules bump script | `scripts/update_threat_intel.py` |

## Phase 4

| Branch | Goal | Key paths |
|--------|------|-----------|
| `feat/official-sdks` | Python + Node clients | `packages/python`, `packages/node` |
| `feat/gateway-proxy` | OpenAI-compatible proxy | `gateway/` |
| `feat/control-plane-dashboard` | Usage UI | `console/` |
| `feat/red-team-eval-suite` | Adversarial CI tests | `tests/adversarial/` |

## Suggested release tags on `main`

```bash
git tag v1.1.0 <merge-commit-of-feat/plan-gating>
git tag v1.2.0 <merge-commit-of-feat/hybrid-detection>
git tag v2.0.0 main
```

## Notes

- `data/*.db` is gitignored; never commit SQLite files.
- Branches `feat/batch-scan` and `feat/threat-intel-feed` may share files with adjacent merges; use `git log feat/<name> -1` for the anchor commit.
