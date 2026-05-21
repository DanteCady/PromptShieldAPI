# PromptShield Console

Minimal dashboard reading scan stats from the API SQLite database.

```bash
# Run API first so scans populate data/promptshield.db
uvicorn console.main:app --port 8081
```

Open http://127.0.0.1:8081
