"""Minimal PromptShield control-plane (usage from SQLite)."""

import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

DB = Path(__file__).resolve().parent.parent / "data" / "promptshield.db"

app = FastAPI(title="PromptShield Console")


def _stats():
    if not DB.exists():
        return {"total": 0, "blocked": 0, "warned": 0}
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM scans")
    total = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM scans WHERE decision='block'")
    blocked = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM scans WHERE decision='warn'")
    warned = cur.fetchone()[0]
    conn.close()
    return {"total": total, "blocked": blocked, "warned": warned}


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    s = _stats()
    return f"""
    <!DOCTYPE html>
    <html><head><title>PromptShield Console</title></head>
    <body>
      <h1>PromptShield Console</h1>
      <ul>
        <li>Total scans: {s['total']}</li>
        <li>Blocked: {s['blocked']}</li>
        <li>Warned: {s['warned']}</li>
      </ul>
      <p>Connect to the API database at <code>{DB}</code></p>
    </body></html>
    """
