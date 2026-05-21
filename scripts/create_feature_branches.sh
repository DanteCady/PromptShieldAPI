#!/usr/bin/env bash
# Create feat/* branches per north-star plan (sequential merge into main for a working tree).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! git rev-parse --verify integration/north-star-v2 >/dev/null 2>&1; then
  echo "Run from repo with branch integration/north-star-v2 (full implementation commit)."
  exit 1
fi

INTEGRATION="integration/north-star-v2"
BASE="$(git merge-base main "$INTEGRATION" 2>/dev/null || git rev-parse main)"

merge_feature() {
  local branch="$1"
  shift
  echo "=== $branch ==="
  git checkout main
  git checkout -B "$branch"
  if [ "$#" -gt 0 ]; then
    git checkout "$INTEGRATION" -- "$@"
  fi
  git reset HEAD data/ 2>/dev/null || true
  git checkout HEAD -- data/ 2>/dev/null || true
  git add -A
  git reset HEAD data/*.db 2>/dev/null || true
  if git diff --cached --quiet; then
    echo "No changes for $branch, skipping commit."
  else
    git commit -m "feat: ${branch#feat/}"
  fi
  git checkout main
  git merge --no-ff "$branch" -m "Merge $branch"
}

# Phase 0
merge_feature feat/scan-engine-v2 \
  app/services/scan_pipeline.py \
  app/services/scanner.py

# Phase 1 (parallel in plan; sequential merges here)
merge_feature feat/scan-response-v2 \
  app/models/schemas.py \
  app/core/config.py \
  app/api/routes/health.py \
  app/services/scan_pipeline.py \
  app/api/routes/scan.py \
  app/api/deps.py

merge_feature feat/policy-packs \
  app/policies \
  app/services/policies.py \
  app/services/scan_pipeline.py \
  app/models/schemas.py \
  app/main.py

merge_feature feat/messages-envelope \
  app/models/schemas.py \
  app/services/scan_pipeline.py \
  tests/test_pipeline.py

merge_feature feat/output-scan \
  app/services/detectors/output.py \
  app/services/detectors/__init__.py \
  app/services/scan_pipeline.py \
  app/api/routes/scan.py

merge_feature feat/custom-inline-rules \
  app/services/detectors/custom.py \
  app/services/scan_pipeline.py \
  app/models/schemas.py

merge_feature feat/batch-scan \
  app/models/schemas.py \
  app/api/routes/scan.py

merge_feature feat/feedback-api \
  app/services/storage.py \
  app/api/routes/feedback.py \
  app/api/deps.py \
  app/main.py \
  tests/test_extended_api.py

merge_feature feat/plan-gating \
  app/middleware/plan_limits.py \
  app/main.py \
  tests/test_plan_limits.py \
  docs/rapidapi-docs.md \
  README.md \
  .env.example \
  .gitignore

# Phase 2
merge_feature feat/scan-modes \
  app/services/detectors/ml.py \
  app/services/scan_pipeline.py \
  app/models/schemas.py \
  app/middleware/plan_limits.py

merge_feature feat/context-aware-scoring \
  app/services/scan_pipeline.py \
  tests/test_pipeline.py

merge_feature feat/document-scan \
  app/api/routes/scan.py \
  app/models/schemas.py \
  app/services/scan_pipeline.py \
  tests/test_extended_api.py

merge_feature feat/rules-versioning \
  app/core/config.py \
  docs/rules-changelog.md \
  scripts/update_threat_intel.py

merge_feature feat/hybrid-detection \
  app/services/detectors/ml.py \
  app/core/config.py \
  .env.example

# Phase 3
merge_feature feat/scan-persistence \
  app/services/storage.py \
  app/api/routes/scan.py \
  requirements.txt

merge_feature feat/compliance-evidence \
  app/api/routes/reports.py \
  app/main.py \
  tests/test_extended_api.py

merge_feature feat/policy-as-code \
  app/api/routes/policies.py \
  app/services/policies.py \
  app/main.py

merge_feature feat/webhook-review \
  app/services/webhooks.py \
  app/models/schemas.py \
  app/services/scan_pipeline.py \
  app/api/routes/scan.py

merge_feature feat/threat-intel-feed \
  scripts/update_threat_intel.py \
  docs/rules-changelog.md

# Phase 4
merge_feature feat/official-sdks \
  packages/python \
  packages/node

merge_feature feat/gateway-proxy \
  gateway

merge_feature feat/control-plane-dashboard \
  console

merge_feature feat/red-team-eval-suite \
  tests/adversarial

# Final: ensure main matches integration
git checkout main
git checkout "$INTEGRATION" -- .
git add -A
if ! git diff --cached --quiet; then
  git commit -m "chore: align main with north-star integration"
fi

echo "Done. Feature branches created and merged into main."
git branch --list 'feat/*'
