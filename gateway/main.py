"""
PromptShield Gateway — minimal OpenAI-compatible proxy.

Usage:
  PROMPTSHIELD_URL=http://localhost:8000 OPENAI_API_KEY=sk-... uvicorn gateway.main:app --port 8080
"""

import os

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

PROMPTSHIELD_URL = os.environ.get("PROMPTSHIELD_URL", "http://127.0.0.1:8000")
OPENAI_BASE = os.environ.get("OPENAI_BASE", "https://api.openai.com/v1")

app = FastAPI(title="PromptShield Gateway")


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> Response:
    body = await request.json()
    messages = body.get("messages") or []
    scan_body = {"messages": messages, "redact": False}
    async with httpx.AsyncClient(timeout=60.0) as client:
        scan_resp = await client.post(
            f"{PROMPTSHIELD_URL.rstrip('/')}/v1/scan",
            json=scan_body,
            headers={"Content-Type": "application/json"},
        )
        if scan_resp.status_code != 200:
            return JSONResponse(scan_resp.status_code, scan_resp.json())
        scan_data = scan_resp.json()
        if scan_data.get("decision") == "block":
            return JSONResponse(
                400,
                {
                    "error": {
                        "message": "Prompt blocked by PromptShield",
                        "type": "promptshield_block",
                        "scan_id": scan_data.get("scan_id"),
                    }
                },
            )
        upstream = await client.post(
            f"{OPENAI_BASE.rstrip('/')}/chat/completions",
            json=body,
            headers={
                "Authorization": request.headers.get("Authorization", ""),
                "Content-Type": "application/json",
            },
        )
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type"),
        )
