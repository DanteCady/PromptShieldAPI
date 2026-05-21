import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from app.core.config import Settings, get_settings
from app.models.schemas import Decision, ScanResponse


def _db_path_from_url(url: str) -> Path:
    if url.startswith("sqlite:///"):
        return Path(url.replace("sqlite:///", ""))
    return Path("data/promptshield.db")


class StorageService:
    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self.db_path = _db_path_from_url(self.settings.database_url)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    policy_id TEXT NOT NULL,
                    rules_version TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    scanned_length INTEGER NOT NULL,
                    summary_json TEXT NOT NULL,
                    prompt_stored INTEGER DEFAULT 0,
                    prompt_text TEXT
                );
                CREATE TABLE IF NOT EXISTS feedback (
                    feedback_id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    finding_id TEXT,
                    false_positive INTEGER,
                    comment TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS stored_policies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    yaml_content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def save_scan(
        self,
        response: ScanResponse,
        *,
        prompt: Optional[str] = None,
        store_prompt: bool = False,
    ) -> None:
        store = store_prompt and self.settings.store_prompts
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, created_at, decision, risk_score, policy_id,
                    rules_version, mode, scanned_length, summary_json,
                    prompt_stored, prompt_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    response.scan_id,
                    datetime.now(timezone.utc).isoformat(),
                    response.decision.value,
                    response.risk_score,
                    response.policy_id,
                    response.rules_version,
                    response.mode.value,
                    response.scanned_length,
                    json.dumps(response.summary.model_dump()),
                    1 if store and prompt else 0,
                    prompt if store else None,
                ),
            )

    def save_feedback(
        self,
        scan_id: str,
        finding_id: Optional[str],
        false_positive: bool,
        comment: Optional[str],
    ) -> str:
        feedback_id = str(uuid.uuid4())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO feedback (feedback_id, scan_id, finding_id, false_positive, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    scan_id,
                    finding_id,
                    1 if false_positive else 0,
                    comment,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        return feedback_id

    def evidence_report(
        self, from_date: datetime, to_date: datetime
    ) -> dict[str, Any]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT decision, summary_json, policy_id, rules_version
                FROM scans
                WHERE created_at >= ? AND created_at <= ?
                """,
                (from_date.isoformat(), to_date.isoformat()),
            ).fetchall()

        total = len(rows)
        blocked = warned = reviewed = allowed = 0
        by_category: dict[str, int] = {
            "pii": 0,
            "secret": 0,
            "injection": 0,
            "compliance": 0,
        }
        policy_versions: dict[str, int] = {}

        for row in rows:
            d = row["decision"]
            if d == Decision.BLOCK.value:
                blocked += 1
            elif d == Decision.WARN.value:
                warned += 1
            elif d == Decision.REVIEW.value:
                reviewed += 1
            else:
                allowed += 1
            summary = json.loads(row["summary_json"])
            for key in by_category:
                by_category[key] += summary.get(f"{key}_count", 0)
            pid = row["policy_id"]
            policy_versions[pid] = policy_versions.get(pid, 0) + 1

        rules_version = self.settings.rules_version
        if rows:
            rules_version = rows[0]["rules_version"]

        return {
            "from_date": from_date,
            "to_date": to_date,
            "total_scans": total,
            "blocked": blocked,
            "warned": warned,
            "reviewed": reviewed,
            "allowed": allowed,
            "by_category": by_category,
            "policy_versions": policy_versions,
            "rules_version": rules_version,
        }

    def save_policy(self, name: str, yaml_content: str) -> str:
        policy_id = str(uuid.uuid4())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO stored_policies (id, name, yaml_content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    policy_id,
                    name,
                    yaml_content,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        return policy_id

    def get_policy(self, policy_id: str) -> Optional[dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM stored_policies WHERE id = ?", (policy_id,)
            ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "yaml_content": row["yaml_content"],
            "created_at": row["created_at"],
        }

    def list_policies(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, name, yaml_content, created_at FROM stored_policies ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def purge_old_scans(self) -> int:
        cutoff = datetime.now(timezone.utc) - timedelta(
            days=self.settings.scan_retention_days
        )
        with self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE created_at < ?", (cutoff.isoformat(),)
            )
            return cur.rowcount
