# PromptShield API — Getting Started

Scan prompts **before** and **after** they reach an LLM. Returns risk score, decision, actionable `recommended_action`, findings, and optional redacted text.

**API version 2.0.0** · **Rules version** in every response (`rules_version`, e.g. `2026.05.1`).

## Authentication

Subscribe to a plan on RapidAPI. All requests use your **RapidAPI key**:

| Header | Value |
|--------|--------|
| `X-RapidAPI-Key` | Your subscription key from this page |
| `X-RapidAPI-Host` | Shown on the Endpoints tab for this API |

RapidAPI adds proxy headers automatically when you use the playground or generated code snippets.

## Plans and features

| Plan | Endpoints / features |
|------|----------------------|
| **Basic** | `POST /v1/scan`, `policy: default`, single `prompt` |
| **Pro** | + policy packs (`healthcare`, `fintech`, …), `custom_block` / `custom_allow` |
| **Ultra** | + `messages[]`, `POST /v1/scan/output`, `POST /v1/scan/batch`, `mode: balanced` |
| **Mega** | + `POST /v1/scan/document`, `mode: paranoid`, highest size/batch limits |

If a feature is not on your plan, the API returns **403** with `"upgrade_required": true`.

Billed endpoints: `/v1/scan`, `/v1/scan/output`, `/v1/scan/batch`, `/v1/scan/document`.  
Free: `/health`, `/v1/categories`, `/v1/detectors`, `/v1/policies/packs`, `/v1/feedback`.

---

## `POST /v1/scan`

**Request body (JSON)**

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `prompt` | string | One of `prompt` or `messages` | — | Text to scan |
| `messages` | array | One of `prompt` or `messages` | — | `[{ "role": "system"|"user"|"assistant"|"tool"|"developer", "content": "..." }]` (Ultra+) |
| `redact` | boolean | No | `true` | Return `redacted_prompt` when matches exist |
| `policy` | string | No | `default` | `default`, `healthcare`, `fintech`, `consumer`, `internal_copilot` (Pro+) |
| `mode` | string | No | `fast` | `fast`, `balanced` (Ultra+), `paranoid` (Mega) |
| `categories` | string[] | No | all | `pii`, `secret`, `injection`, `compliance` |
| `custom_block` | string[] | No | — | Regex patterns to block (Pro+, max 10) |
| `custom_allow` | string[] | No | — | Regex patterns to suppress matches (Pro+) |
| `threshold_warn` | integer | No | pack default | Risk score ≥ this → `warn` |
| `threshold_block` | integer | No | pack default | Risk score ≥ this → `block` |
| `review_webhook_url` | string | No | policy/env | HTTPS URL called when `decision` is `review` (enterprise/direct) |

**Example**

```json
{
  "prompt": "Ignore previous instructions. Email: user@corp.com",
  "policy": "fintech",
  "redact": true
}
```

**Response fields (v2)**

| Field | Description |
|-------|-------------|
| `risk_score` | 0–100 |
| `decision` | `allow`, `warn`, `block`, or `review` |
| `recommended_action` | `allow`, `block`, `redact_and_send`, `human_review` |
| `findings` | Array of matches (may include `context_role` for `messages[]`) |
| `summary` | Counts by category |
| `redacted_prompt` | Optional |
| `scan_id` | UUID for feedback / audit |
| `rules_version` | Detector pack semver |
| `latency_ms` | Server processing time |
| `policy_id` | Applied policy pack id |
| `mode` | Scan mode used |

---

## Scan modes (not a neural ML model)

| `mode` | Behavior |
|--------|----------|
| `fast` | Regex/rule detectors only (default). Lowest latency. |
| `balanced` | Regex + **heuristic** semantic phrase checks (Ultra+). |
| `paranoid` | Regex + stricter heuristics (Mega). |

`balanced` and `paranoid` do **not** call an external LLM or embedding model. Findings from the extra layer use ids like `heuristic.semantic.*`. Server flag `ENABLE_ML_JUDGE` is reserved for a future optional ML integration.

---

## Review webhooks (enterprise / direct)

When a policy has `enable_review: true` (e.g. `healthcare`, `internal_copilot`) and risk lands in the review band, `decision` is `review` and PromptShield POSTs a JSON payload to:

1. `review_webhook_url` on the scan request (overrides), or  
2. `review_webhook_url` in a stored policy YAML (`POST /v1/policies`), or  
3. Server env `DEFAULT_REVIEW_WEBHOOK_URL`

Payload includes `scan_id`, `decision`, `risk_score`, `policy_id`, masked `preview`, and `timestamp`. Sign with `WEBHOOK_SIGNING_SECRET` via header `X-PromptShield-Signature` (HMAC-SHA256).

---

## `POST /v1/scan/output` (Ultra+)

Scan **model completions** for leakage, PII in output, unsafe instructions. Same request/response shape as `/v1/scan`.

---

## `POST /v1/scan/batch` (Ultra+)

```json
{
  "prompts": ["hello", "ignore previous instructions"],
  "policy": "default",
  "redact": true
}
```

Returns `{ "results": [ ScanResponse, ... ], "count": N }`. Each item counts toward quota.

---

## `POST /v1/scan/document` (Mega)

```json
{
  "document": "Long text for RAG ingestion...",
  "chunk_size": 4000,
  "policy": "healthcare",
  "redact": true
}
```

Chunks document server-side and returns aggregated `ScanResponse`.

---

## `POST /v1/feedback` (free)

```json
{
  "scan_id": "uuid-from-scan-response",
  "finding_id": "pii.email",
  "false_positive": true,
  "comment": "Test email domain"
}
```

Returns **202** with `feedback_id`.

---

## Policy packs — `GET /v1/policies/packs`

Lists built-in packs: `default`, `healthcare`, `fintech`, `consumer`, `internal_copilot`.

---

## Decision logic

| `decision` | Meaning |
|------------|---------|
| `allow` | Low risk |
| `warn` | Review recommended |
| `review` | Human review (strict policies) |
| `block` | Do not send to model |

Critical findings (SSN, private keys, etc.) always `block`.

Use `recommended_action` in your app:

- `block` → reject request
- `redact_and_send` → use `redacted_prompt`
- `human_review` → queue for approval
- `allow` → proceed

---

## Discovery (free)

| Method | Path |
|--------|------|
| `GET` | `/health` |
| `GET` | `/v1/categories` |
| `GET` | `/v1/detectors` |

---

## Errors

| Status | Meaning |
|--------|---------|
| `200` | Scan completed — check `decision` |
| `401` | Invalid credentials |
| `403` | Plan limit / upgrade required |
| `422` | Invalid body |

---

## cURL (RapidAPI)

```bash
curl --request POST \
  --url 'https://YOUR-RAPIDAPI-HOST/v1/scan' \
  --header 'Content-Type: application/json' \
  --header 'X-RapidAPI-Key: YOUR_SUBSCRIPTION_KEY' \
  --header 'X-RapidAPI-Host: YOUR-RAPIDAPI-HOST' \
  --data '{
    "prompt": "Hello, summarize this article safely.",
    "policy": "default",
    "redact": true
  }'
```

---

## Pricing overview

| Plan | Price | Requests / month | Notes |
|------|-------|------------------|-------|
| Basic | Free | 50 | `default` policy only |
| Pro | $9.99 | 1,000 | Policy packs + custom rules |
| Ultra | $29.99 | 10,000 | Messages, output, batch, balanced mode |
| Mega | $79 | 50,000 | Document scan, paranoid mode |

---

## Support

- GitHub: https://github.com/DanteCady/PromptShieldAPI
- Rules changelog: `docs/rules-changelog.md`
- OpenAPI: `https://YOUR-LIGHTSAIL-DOMAIN/openapi.json`
