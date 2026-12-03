"""Append-only, hash-chained audit log.

Each entry stores the hash of the previous entry, so editing or deleting any
row (even outside the app, bypassing the SQL triggers) breaks the chain and
`triage audit verify` reports where.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, ts: str, run_id: str | None, actor: str, action: str, detail: str) -> str:
    payload = json.dumps([prev, ts, run_id, actor, action, detail], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class AuditLog:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def record(self, actor: str, action: str, run_id: str | None = None, /, **detail) -> str:
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        body = json.dumps(detail, sort_keys=True, default=str)
        self.conn.execute("BEGIN IMMEDIATE")  # serialise writers so the chain can't fork
        try:
            row = self.conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            h = _digest(prev, ts, run_id, actor, action, body)
            self.conn.execute(
                "INSERT INTO audit (ts, run_id, actor, action, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (ts, run_id, actor, action, body, prev, h),
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
        return h

    def entries(self, run_id: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM audit", ()
        if run_id:
            q, args = q + " WHERE run_id = ?", (run_id,)
        return [dict(r) for r in self.conn.execute(q + " ORDER BY id", args)]

    def verify(self) -> tuple[bool, int, int | None]:
        """Returns (ok, entries_checked, first_bad_id)."""
        prev, n = GENESIS, 0
        for r in self.conn.execute("SELECT * FROM audit ORDER BY id"):
            n += 1
            expected = _digest(prev, r["ts"], r["run_id"], r["actor"], r["action"], r["detail"])
            if r["prev_hash"] != prev or r["hash"] != expected:
                return False, n, r["id"]
            prev = r["hash"]
        return True, n, None

    def export_jsonl(self, path: Path, run_id: str | None = None) -> int:
        rows = self.entries(run_id)
        with path.open("w", encoding="utf-8") as fh:
            for r in rows:
                r["detail"] = json.loads(r["detail"])
                fh.write(json.dumps(r) + "\n")
        return len(rows)
