"""Bearer-token auth with role-based permissions.

Same pattern as Team Ops MCP: random tokens shown once, only a SHA-256 hash
stored, roles map to permissions, deactivation and rotation supported.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

PERMISSIONS = {
    "analyst": {"run.start", "run.view"},
    "approver": {"run.view", "run.approve"},
    "admin": {"run.start", "run.view", "run.approve", "users.manage", "audit.view"},
}


class AuthError(Exception):
    """Missing, unknown or deactivated token."""


class Forbidden(Exception):
    """Authenticated, but the role doesn't allow this action."""


@dataclass(frozen=True)
class User:
    username: str
    role: str

    def can(self, perm: str) -> bool:
        return perm in PERMISSIONS.get(self.role, set())


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def create_user(conn: sqlite3.Connection, username: str, role: str, rotate: bool = False) -> str:
    if role not in PERMISSIONS:
        raise ValueError(f"role must be one of {sorted(PERMISSIONS)}")
    token = "vt_" + secrets.token_urlsafe(32)
    exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
    if exists and not rotate:
        raise ValueError(f"user {username!r} exists; use rotate to issue a new token")
    if exists:
        conn.execute("UPDATE users SET token_hash = ?, role = ?, active = 1 WHERE username = ?",
                     (_hash(token), role, username))
    else:
        conn.execute("INSERT INTO users (username, role, token_hash, created_at) VALUES (?, ?, ?, ?)",
                     (username, role, _hash(token), _now()))
    return token


def deactivate(conn: sqlite3.Connection, username: str) -> bool:
    cur = conn.execute("UPDATE users SET active = 0 WHERE username = ?", (username,))
    return cur.rowcount > 0


def authenticate(conn: sqlite3.Connection, token: str | None) -> User:
    if not token:
        raise AuthError("no token given (use --token or TRIAGE_TOKEN)")
    row = conn.execute("SELECT username, role, active FROM users WHERE token_hash = ?", (_hash(token),)).fetchone()
    if row is None or not row["active"]:
        raise AuthError("invalid or deactivated token")
    conn.execute("UPDATE users SET last_used_at = ? WHERE username = ?", (_now(), row["username"]))
    return User(row["username"], row["role"])


def require(user: User, perm: str) -> None:
    if not user.can(perm):
        raise Forbidden(f"{user.username} ({user.role}) is not allowed to {perm}")
