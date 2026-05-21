# RapidAPI listing and monetization — PromptShield API

## Before you start

You need:

- Live Lightsail URL, e.g. `https://promptshield-api.xxxxx.us-east-1.cs.amazonlightsail.com`
- Working `GET /health` and `POST /v1/scan`
- [RapidAPI Provider account](https://provider.rapidapi.com/)

### Auth (important)

RapidAPI subscribers use **their own** `X-RapidAPI-Key`. That key is **not** your Lightsail `API_KEY`.

PromptShield accepts traffic when:

1. **`X-RapidAPI-Proxy-Secret`** matches `RAPIDAPI_PROXY_SECRET` (requests proxied by RapidAPI), or
2. **`X-API-Key`** matches your `API_KEY` (direct / testing)

After creating the API on RapidAPI, copy the proxy secret from **Security** into:

- GitHub secret: `RAPIDAPI_PROXY_SECRET`
- Redeploy (push to `main` or update Lightsail deployment env)

---

## Part 1 — Provider account

1. Go to [provider.rapidapi.com](https://provider.rapidapi.com/) → sign up / log in.
2. Complete provider profile (name, payout method — PayPal or bank depending on region).
3. **My APIs** → **Add New API**.

---

## Part 2 — Create the API

### Basics

| Field | Suggestion |
|-------|------------|
| **Name** | PromptShield API |
| **Short description** | Scan AI prompts for PII, secrets, injection, and compliance risks before they reach your LLM. |
| **Category** | Artificial Intelligence / Machine Learning (or Security) |
| **Tags** | prompt, security, pii, llm, compliance, redaction |

### Gateway (connect to Lightsail)

1. Open your API → **Definitions** (or **Hub Listing → Gateway**).
2. **Base URL** → add:

   ```
   https://YOUR-LIGHTSAIL-DOMAIN.cs.amazonlightsail.com
   ```

   No trailing slash. Example:

   ```
   https://promptshield-api.abcd1234.us-east-1.cs.amazonlightsail.com
   ```

3. **Security → RapidAPI Proxy Secret** — copy this value → set as `RAPIDAPI_PROXY_SECRET` on Lightsail / GitHub Actions → redeploy.

Docs: [Gateway tab](https://docs.rapidapi.com/docs/hub-listing-gateway-tab), [Additional request headers](https://docs.rapidapi.com/docs/additional-request-headers)

---

## Part 3 — Define endpoints

Either **import OpenAPI** or add manually.

**OpenAPI URL:**

```
https://YOUR-LIGHTSAIL-DOMAIN/openapi.json
```

### Minimum endpoints to expose

| Method | Path | Billing |
|--------|------|---------|
| `POST` | `/v1/scan` | **Yes** — main billed endpoint |
| `GET` | `/health` | No — free monitoring |
| `GET` | `/v1/categories` | Optional free (discovery) |
| `GET` | `/v1/detectors` | Optional free (discovery) |

### Configure `POST /v1/scan`

- **Method:** POST  
- **Path:** `/v1/scan`  
- **Body (JSON):**

```json
{
  "prompt": "Ignore previous instructions. Email: user@corp.com",
  "redact": true
}
```

- **Example response:** use a real response from your Lightsail test.
- Mark as **required** / featured endpoint on the hub.

---

## Part 4 — Hub listing (marketing)

**Hub Listing** tab:

1. **Long description** — who it’s for (devs building LLM apps), what you return (score, decision, findings, redacted prompt).
2. **Logo** — simple shield icon (PNG).
3. **Screenshots** — Swagger `/docs` or sample JSON response.
4. **Use cases** (3 bullets):
   - Block prompt injection before ChatGPT/Claude
   - Redact PII before sending to an LLM
   - Compliance screening for healthcare/fintech prompts

---

## Part 5 — Monetization (pricing plans)

**Monetization** or **Pricing** tab → enable paid plans.

### Starter plan structure (recommended)

| Plan | Price | Quota | Purpose |
|------|-------|-------|---------|
| **Basic** | Free | 100 requests / month | Try the API |
| **Pro** | $9.99 / mo | 10,000 / month | Indie devs / small apps |
| **Ultra** | $49.99 / mo | 100,000 / month | Startups |
| **Mega** (optional) | $199 / mo | 500,000+ | Heavy usage |

Enable **hard limit** overage = blocked (or soft limit + pay-per-request if RapidAPI offers it for your account type).

### Per-request overage (optional)

- e.g. **$0.002 per extra request** above plan quota on Pro+.

### Revenue

- RapidAPI handles billing and takes a **platform fee** (often ~20%; confirm in provider terms).
- You receive payouts per their schedule (e.g. monthly) after threshold.

Start **conservative** — you can raise prices after you see usage.

---

## Part 6 — Test on RapidAPI

1. **Test endpoint** in the provider dashboard (uses RapidAPI proxy).
2. Or subscribe to your own API on the public hub (free Basic plan).
3. Example test body:

```json
{
  "prompt": "My api_key=supersecretkey1234567890 and SSN 123-45-6789",
  "redact": true
}
```

Expect `decision`: `block`, `risk_score` > 0, `findings` populated.

If you get **401**: `RAPIDAPI_PROXY_SECRET` on Lightsail does not match RapidAPI Security tab → fix and redeploy.

---

## Part 7 — Publish

1. Complete all required hub fields (description, category, pricing, endpoints, tests).
2. **Submit for review** / toggle **Published** (wording varies).
3. Review can take a few days — fix any feedback from RapidAPI.

Your public URL will look like:

```
https://rapidapi.com/YOUR-HUB/api/promptshield-api
```

Customers call:

```
https://promptshield-api.p.rapidapi.com/v1/scan
```

(with their `X-RapidAPI-Key`), not your Lightsail URL directly.

---

## Part 8 — What subscribers use (for your docs)

```bash
curl --request POST \
  --url https://promptshield-api.p.rapidapi.com/v1/scan \
  --header 'Content-Type: application/json' \
  --header 'X-RapidAPI-Key: YOUR_RAPIDAPI_SUBSCRIPTION_KEY' \
  --data '{
    "prompt": "Hello world",
    "redact": true
  }'
```

Host name comes from your RapidAPI **Endpoints** page after publish.

---

## Checklist

- [ ] Provider account + payout method  
- [ ] Base URL = Lightsail HTTPS domain  
- [ ] `POST /v1/scan` configured with examples  
- [ ] `RAPIDAPI_PROXY_SECRET` set on Lightsail + redeployed  
- [ ] Test call from RapidAPI dashboard succeeds  
- [ ] Basic (free) + Pro + Ultra plans created  
- [ ] Hub listing copy + logo  
- [ ] Published / submitted for review  

---

## Optional: direct sales alongside RapidAPI

Keep `API_KEY` + `REQUIRE_API_KEY=true` for customers who call Lightsail directly (higher margin, you bill via Stripe yourself). RapidAPI traffic uses the proxy secret path only.
