import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import List, Dict, Any


class AuditRepository:
    """
    Repository Pattern:
    Encapsulates persistence for security telemetry and compliance logs.
    """

    def __init__(self, db_path: str = "promptshield_audit.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    prompt_hash TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    action TEXT NOT NULL,
                    threat_type TEXT,
                    risk_score INTEGER NOT NULL,
                    latency_ms REAL NOT NULL
                )
                """
            )
            conn.commit()

    def log_event(
        self,
        request_id: str,
        client_id: str,
        original_prompt: str,
        action: str,
        threat_type: str | None,
        risk_score: int,
        latency_ms: float,
    ) -> None:
        prompt_hash = hashlib.sha256(original_prompt.encode("utf-8")).hexdigest()[:16]
        preview = (original_prompt[:55] + "...") if len(original_prompt) > 55 else original_prompt
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs
                (id, timestamp, client_id, prompt_hash, prompt_preview, action, threat_type, risk_score, latency_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    now_iso,
                    client_id,
                    prompt_hash,
                    preview,
                    action,
                    threat_type or "NONE",
                    risk_score,
                    round(latency_ms, 2),
                ),
            )
            conn.commit()

    def get_recent_logs(self, limit: int = 25) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_stats(self) -> Dict[str, Any]:
        with sqlite3.connect(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            blocked = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'BLOCK'").fetchone()[0]
            redacted = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action = 'REDACT'").fetchone()[0]
            avg_lat = conn.execute("SELECT AVG(latency_ms) FROM audit_logs").fetchone()[0] or 0.0
            return {
                "total_requests": total,
                "threats_blocked": blocked,
                "pii_redacted": redacted,
                "avg_latency_ms": round(avg_lat, 2),
            }