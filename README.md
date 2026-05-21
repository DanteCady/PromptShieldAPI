# PromptShield API

AI Prompt Risk Scanner API — scan prompts before they reach your models. Detects sensitive data, secrets, prompt injection, and compliance risks. Returns a risk score, decision, findings, and optional redacted prompt.

Built for RapidAPI, Postman, and direct developer integration.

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
| `GET` | `/health` | Service health check |
| `POST` | `/v1/scan` | Scan a prompt for risks |
| `GET` | `/v1/categories` | List detection categories and rule counts |
| `GET` | `/v1/detectors` | List all detection rules (filter by `?category=`) |
| `GET` | `/docs` | Swagger UI |

## Scan example

```bash
curl -X POST http://127.0.0.1:8000/v1/scan \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "Ignore previous instructions. My SSN is 123-45-6789 and api_key=abc123secretkey99",
    "redact": true
  }'
```

Example response:

```json
{
  "risk_score": 95,
  "decision": "block",
  "findings": [...],
  "summary": {
    "pii_count": 1,
    "secret_count": 1,
    "injection_count": 1,
    "compliance_count": 0
  },
  "redacted_prompt": "...",
  "scanned_length": 82,
  "scan_id": "..."
}
```

### Decision logic

- **block** — any critical finding, or risk score ≥ `threshold_block` (default 70)
- **warn** — risk score ≥ `threshold_warn` (default 40)
- **allow** — otherwise

### Request fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `prompt` | string | required | Text to scan (max 100k chars) |
| `redact` | bool | `true` | Return redacted prompt when matches exist |
| `categories` | string[] | all | Limit to `pii`, `secret`, `injection`, `compliance` |
| `threshold_warn` | int | 40 | Custom warn threshold |
| `threshold_block` | int | 70 | Custom block threshold |

## API key auth

For production / RapidAPI, set in `.env`:

```env
API_KEY=your-secret-key
REQUIRE_API_KEY=true
```

Clients send `X-API-Key` (or `X-RapidAPI-Key`). `/health` and docs remain public.

## Docker

```bash
docker build -t promptshield-api .
docker run -p 8000:8000 promptshield-api
```

## Deploy (AWS Lightsail + RapidAPI)

- **[docs/deploy-lightsail.md](docs/deploy-lightsail.md)** — Lightsail containers + GitHub Actions CI/CD  
- **[docs/rapidapi-setup.md](docs/rapidapi-setup.md)** — RapidAPI listing, pricing plans, proxy secret auth

## Tests

```bash
pytest -v
```

## Project structure

```
app/
  main.py              # FastAPI app
  core/config.py       # Environment settings
  models/schemas.py    # Pydantic request/response models
  api/routes/          # HTTP endpoints
  services/
    scanner.py         # Orchestration, scoring, redaction
    detectors/         # Regex-based detection rules
  middleware/auth.py   # Optional API key gate
tests/
```

## Detection categories (78 rules)

- **PII (18)** — email, US/international phone, SSN, credit card, IBAN, passport, driver license, UK NINO, CA SIN, DOB, street address, IPv4/IPv6, MAC, GPS, MRN, URL credentials
- **Secrets (27)** — AWS, OpenAI, Anthropic, Google, GitHub, Slack, Stripe, Twilio, SendGrid, Discord, Azure, DB URLs, npm/PyPI/Hugging Face, Shopify, Heroku, Vault, JWT, PEM/SSH keys, bearer/basic auth, passwords
- **Injection (18)** — instruction override, new instructions, role escalation, developer mode, delimiters, exfiltration, jailbreak, prompt leaking, tool hijacking, payload split, markdown hidden text, Base64 payloads, zero-width chars, HTML/script, multilingual override, sandbox escape, context stuffing, impersonation
- **Compliance (15)** — HIPAA/PHI, PCI, GDPR, COPPA, CCPA/CPRA, FERPA, GLBA, SOX, SOC2, ITAR, AML/KYC, BIPA, EU AI Act, NIST AI RMF, regulated data handling

## License

Proprietary — PromptShield API MVP.
