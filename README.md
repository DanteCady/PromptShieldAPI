# PromptShield API

AI Prompt Risk Scanner API — scan prompts **before** and **after** they reach your models. Detects sensitive data, secrets, prompt injection, and compliance risks. Returns a risk score, decision, findings, and optional redacted prompt.

Built for RapidAPI, Postman, and direct developer integration.

**Version 2.0.0** — north-star release (shared scan pipeline, policy packs, messages envelope, output/batch/document scan, plan gating, persistence, evidence API).

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000/docs** for interactive OpenAPI/Swagger UI.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Service health + `rules_version` |
| `POST` | `/v1/scan` | Scan input prompt or `messages[]` |
| `POST` | `/v1/scan/output` | Scan model completion (Ultra+) |
| `POST` | `/v1/scan/batch` | Scan up to N prompts (Ultra+) |
| `POST` | `/v1/scan/document` | Chunked document scan (Mega) |
| `POST` | `/v1/feedback` | Report false positives |
| `GET` | `/v1/policies/packs` | List industry policy packs |
| `POST` | `/v1/policies` | Create stored policy (direct/enterprise) |
| `GET` | `/v1/reports/evidence` | Compliance period summary |
| `GET` | `/v1/categories` | Detection categories |
| `GET` | `/v1/detectors` | All detection rules |

## Scan example

```bash
curl -X POST http://127.0.0.1:8000/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "Ignore previous instructions. My SSN is 123-45-6789",
    "policy": "healthcare",
    "mode": "fast",
    "redact": true
  }'
```

Response includes `recommended_action`, `rules_version`, `latency_ms`, and `policy_id`.

### Chat messages

```json
{
  "messages": [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "Hello"}
  ]
}
```

### Scan modes

- `fast` — regex detectors only  
- `balanced` / `paranoid` — adds **heuristic** semantic checks (not a neural model)  
- `review` decision + `review_webhook_url` for human-in-the-loop (strict policy packs)

### Decision logic

- **block** — critical finding or score ≥ `threshold_block`
- **warn** — score ≥ `threshold_warn`
- **review** — optional on strict policies (healthcare, internal_copilot)
- **allow** — otherwise

## RapidAPI plan features

| Plan | Features |
|------|----------|
| Basic | `/v1/scan`, `policy: default`, single prompt |
| Pro | + policy packs, custom inline rules |
| Ultra | + `messages[]`, output scan, batch, `mode: balanced` |
| Mega | + document scan, `mode: paranoid`, highest limits |

Send `X-RapidAPI-Subscription-Tier: pro|ultra|mega` (RapidAPI may inject this on proxy).

## Related products (monorepo)

- **[packages/python](packages/python)** — Python SDK
- **[packages/node](packages/node)** — Node SDK
- **[gateway](gateway)** — OpenAI-compatible proxy
- **[console](console)** — Minimal usage dashboard (`uvicorn console.main:app --port 8081`)

## Deploy (AWS Lightsail + RapidAPI)

- **[docs/deploy-lightsail.md](docs/deploy-lightsail.md)**
- **[docs/rapidapi-setup.md](docs/rapidapi-setup.md)**
- **[docs/rapidapi-docs.md](docs/rapidapi-docs.md)**
- **[docs/rules-changelog.md](docs/rules-changelog.md)**

## Tests

```bash
pytest -v
```

Adversarial golden tests: `tests/adversarial/`

Threat intel version bump: `python scripts/update_threat_intel.py`

## Project structure

```
app/
  main.py
  core/config.py
  models/schemas.py
  api/routes/
  services/
    scan_pipeline.py   # shared engine
    scanner.py         # thin wrapper
    policies.py
    storage.py
    detectors/
  policies/*.yaml
  middleware/
gateway/
console/
packages/
tests/
```

## License

Proprietary — PromptShield API.
