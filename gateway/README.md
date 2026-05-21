# PromptShield Gateway

Minimal OpenAI-compatible reverse proxy: scans chat messages via PromptShield before forwarding to OpenAI.

```bash
export PROMPTSHIELD_URL=http://127.0.0.1:8000
export OPENAI_API_KEY=sk-...
uvicorn gateway.main:app --port 8080
```

Point your app's OpenAI base URL to `http://localhost:8080/v1`.
