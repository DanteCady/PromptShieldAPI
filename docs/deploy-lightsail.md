# Deploy PromptShield API on AWS Lightsail

This guide uses **Lightsail Container Service** (not a WordPress/LAMP **instance blueprint**). Your repo already includes a `Dockerfile`; Lightsail runs that image behind HTTPS.

**Architecture**

```
GitHub (main) → GitHub Actions → Lightsail Container Service → RapidAPI → customers
```

Official references:

- [Container services](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-container-services.html)
- [Push container images](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-pushing-container-images.html)
- [Create deployments](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-container-services-deployments.html)

---

## What NOT to pick

| Option | Use for PromptShield? |
|--------|------------------------|
| Lightsail **Instance** blueprint: WordPress, LAMP, Node.js | **No** — VM templates for apps you install by hand |
| Lightsail **Instance** + Ubuntu + Docker | Possible, but more ops work |
| Lightsail **Container service** | **Yes** — matches your `Dockerfile` |

There is no “FastAPI blueprint.” You choose a **container power plan** (Nano/Micro/Small), not LAMP/WordPress.

---

## Phase 1 — One-time AWS setup (Console)

### Step 1: Create the container service

1. Open [Lightsail Console](https://lightsail.aws.amazon.com/) → **Containers** → **Create container service**.
2. **AWS Region** — pick one and keep it everywhere (e.g. `us-east-1`). RapidAPI does not care which region.
3. **Container service name** — `promptshield-api` (must match GitHub secret `LIGHTSAIL_SERVICE_NAME` later).
4. **Power** — **Nano** ($7/mo) for MVP; **Micro** if you expect more traffic.
5. **Scale** — **1** node.
6. Create the service. You can **skip** the first deployment wizard (CI/CD will deploy).

Wait until status is **Ready** (empty service is fine).

### Step 2: IAM user for GitHub Actions

1. IAM → **Users** → **Create user** → name: `github-lightsail-promptshield`.
2. Attach policy: **AmazonLightsailFullAccess** (simplest)  
   Or a custom policy limited to your container service (tighter, optional).
3. **Security credentials** → **Create access key** → **Application running outside AWS**.
4. Save **Access key ID** and **Secret access key** (shown once).

### Step 3: GitHub repository secrets

Repo: [DanteCady/PromptShieldAPI](https://github.com/DanteCady/PromptShieldAPI)

**Settings → Secrets and variables → Actions → New repository secret**

| Secret name | Example / notes |
|-------------|-----------------|
| `AWS_ACCESS_KEY_ID` | From IAM user |
| `AWS_SECRET_ACCESS_KEY` | From IAM user |
| `AWS_REGION` | `us-east-1` (same as Lightsail service) |
| `LIGHTSAIL_SERVICE_NAME` | `promptshield-api` |
| `PROMPTSHIELD_API_KEY` | Long random string for `API_KEY` env |
| `REQUIRE_API_KEY` | `true` for production |

Optional (defaults exist in workflow):

| Secret | Default |
|--------|---------|
| `ENVIRONMENT` | `production` |

### Step 4: Enable GitHub Actions

Push `.github/workflows/deploy-lightsail.yml` (included in this repo). On every push to `main`, Actions will:

1. Build the Docker image from `Dockerfile`
2. Push it with `aws lightsail push-container-image`
3. Create a new deployment with health check `GET /health`

---

## Phase 2 — First deploy

### Option A: CI/CD (recommended)

```bash
git add .github/workflows/deploy-lightsail.yml docs/deploy-lightsail.md
git commit -m "Add Lightsail container deploy workflow"
git push origin main
```

1. GitHub → **Actions** → **Deploy to AWS Lightsail** → confirm green run.
2. Lightsail → **Containers** → `promptshield-api` → **Deployments** → wait until **Active**.

### Option B: Manual deploy (no CI yet)

On your laptop (AWS CLI + Docker installed):

```bash
# Install lightsailctl (macOS example)
curl "https://s3.us-west-2.amazonaws.com/lightsailctl/latest/darwin-amd64/lightsailctl-darwin-amd64" -o lightsailctl
chmod +x lightsailctl
sudo mv lightsailctl /usr/local/bin/

aws configure   # use IAM user keys
export AWS_REGION=us-east-1
export SERVICE=promptshield-api

docker build -t promptshield-api:latest .

aws lightsail push-container-image \
  --region $AWS_REGION \
  --service-name $SERVICE \
  --label promptshield \
  --image promptshield-api:latest
```

Note the output line:

```text
Refer to this image as ":promptshield-api.promptshield.1" in deployments.
```

Create `deployment.json` (replace image string with yours):

```json
{
  "containers": {
    "api": {
      "image": ":promptshield-api.promptshield.1",
      "environment": {
        "ENVIRONMENT": "production",
        "REQUIRE_API_KEY": "true",
        "API_KEY": "YOUR_STRONG_SECRET"
      },
      "ports": {
        "8000": "HTTP"
      }
    }
  },
  "publicEndpoint": {
    "containerName": "api",
    "containerPort": 8000,
    "healthCheck": {
      "path": "/health",
      "successCodes": "200-299",
      "intervalSeconds": 10,
      "timeoutSeconds": 5
    }
  }
}
```

Deploy:

```bash
aws lightsail create-container-service-deployment \
  --region $AWS_REGION \
  --service-name $SERVICE \
  --cli-input-json file://deployment.json
```

---

## Phase 3 — Get your public URL

1. Lightsail → **Containers** → `promptshield-api`.
2. Copy **Public domain**, e.g.  
   `https://promptshield-api.us-east-1.cs.amazonlightsail.com`
3. Verify:

```bash
curl https://YOUR-DOMAIN/health
curl -X POST https://YOUR-DOMAIN/v1/scan \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_STRONG_SECRET" \
  -d '{"prompt":"Hello world"}'
```

OpenAPI for RapidAPI: `https://YOUR-DOMAIN/openapi.json`

---

## Phase 4 — Connect RapidAPI

1. [RapidAPI Provider Dashboard](https://provider.rapidapi.com/) → **Add API**.
2. **Base URL** — `https://YOUR-DOMAIN` (no trailing slash).
3. Import spec from `https://YOUR-DOMAIN/openapi.json` or define endpoints manually:
   - `POST /v1/scan`
   - `GET /health`
   - `GET /v1/categories`
   - `GET /v1/detectors`
4. **Authentication** — API key header. RapidAPI sends `X-RapidAPI-Key` (already supported in `app/middleware/auth.py`).
5. Set pricing plans and publish when tests pass.

RapidAPI subscribers call RapidAPI; RapidAPI proxies to your Lightsail URL. You do not host code on RapidAPI.

---

## Phase 5 — Custom domain (optional)

Lightsail → your container service → **Custom domains** → attach DNS CNAME.  
Use that domain as the RapidAPI base URL instead of the default `*.cs.amazonlightsail.com` host.

---

## CI/CD workflow details

File: `.github/workflows/deploy-lightsail.yml`

| Trigger | `push` to `main` |
| Manual | **Actions → Run workflow** |

**Flow**

```mermaid
flowchart LR
  A[Push to main] --> B[Build Docker image]
  B --> C[push-container-image]
  C --> D[create-container-service-deployment]
  D --> E[Lightsail HTTPS URL live]
```

**Requirements**

- Container service must exist before the first workflow run.
- `lightsailctl` binary is required for `push-container-image` (installed in the workflow).

**Logs**

- GitHub Actions: failed build/push/deploy
- Lightsail → **Logs** tab: container stdout (uvicorn errors)

---

## Environment variables (production)

| Variable | Value |
|----------|--------|
| `ENVIRONMENT` | `production` |
| `REQUIRE_API_KEY` | `true` |
| `API_KEY` | Same as `PROMPTSHIELD_API_KEY` GitHub secret |
| `DEFAULT_DECISION_THRESHOLD_WARN` | `40` (optional) |
| `DEFAULT_DECISION_THRESHOLD_BLOCK` | `70` (optional) |

Do not commit real `API_KEY` values to git.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Push rejected: service not found | Create container service; check `LIGHTSAIL_SERVICE_NAME` and `AWS_REGION` |
| Deployment unhealthy | Confirm port **8000** HTTP, health path `/health` |
| 401 on scan | Send `X-API-Key` or `X-RapidAPI-Key`; check `REQUIRE_API_KEY` |
| GitHub push protection | No real API keys in tests (already using fixtures) |

---

## Cost snapshot

| Resource | Approx. |
|----------|---------|
| Container Nano, 1 node | ~$7/mo |
| Container Micro | ~$10/mo |
| Data transfer | Lightsail bundle + overage |

No database required for V1.
