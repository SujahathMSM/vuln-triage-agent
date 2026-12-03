"""Everything a caller (CLI, API, MCP tool) needs: auth, runs, approvals.

Authorization lives here, outside the graph: the graph never sees a token,
and resuming a paused run requires an approver who did not start it.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import cached_property

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from . import auth, store
from .audit import AuditLog
from .config import Settings, get_settings
from .graph import build
from .integrations import make_client
from .integrations.cmdb import CmdbClient
from .integrations.jira import JiraClient
from .integrations.qualys import QualysClient
from .llm import get_llm
from .sources.intel import IntelService


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class RunError(Exception):
    pass


class Deps:
    """Clients are created on first use, so approving doesn't need an LLM key."""

    def __init__(self, settings: Settings, audit: AuditLog, progress=None):
        self.settings = settings
        self.audit = audit
        self.progress = progress

    @cached_property
    def qualys(self):
        s = self.settings
        return QualysClient(make_client(s, s.qualys_url, s.qualys_user, s.qualys_pass,
                                        **{"X-Requested-With": "vuln-triage-agent"}))

    @cached_property
    def cmdb(self):
        s = self.settings
        return CmdbClient(make_client(s, s.cmdb_url, s.cmdb_user, s.cmdb_pass))

    @cached_property
    def jira(self):
        s = self.settings
        return JiraClient(make_client(s, s.jira_url, s.jira_user, s.jira_pass), s.jira_project)

    @cached_property
    def intel(self):
        return IntelService(self.settings, progress=self.progress)

    @cached_property
    def llm(self):
        return get_llm(self.settings)


class TriageService:
    def __init__(self, settings: Settings | None = None, progress=None, deps: Deps | None = None):
        self.settings = settings or get_settings()
        self.conn = store.connect(self.settings.db_path)
        self.audit = AuditLog(self.conn)
        self.deps = deps or Deps(self.settings, self.audit, progress)
        self._cp_conn = sqlite3.connect(self.settings.checkpoint_path, check_same_thread=False)
        self.app = build(self.deps).compile(checkpointer=SqliteSaver(self._cp_conn))

    def close(self) -> None:
        self.conn.close()
        self._cp_conn.close()

    # ------------------------------------------------------------ helpers
    def _user(self, token: str | None, perm: str) -> auth.User:
        try:
            user = auth.authenticate(self.conn, token)
        except auth.AuthError as e:
            self.audit.record("anonymous", "auth.failed", reason=str(e), permission=perm)
            raise
        try:
            auth.require(user, perm)
        except auth.Forbidden as e:
            self.audit.record(user.username, "auth.forbidden", permission=perm, reason=str(e))
            raise
        return user

    def _run(self, run_id: str) -> dict:
        row = self.conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            raise RunError(f"no run {run_id}")
        return dict(row)

    @staticmethod
    def _cfg(run_id: str) -> dict:
        return {"configurable": {"thread_id": run_id}}

    # ------------------------------------------------------------ users
    def bootstrap_admin(self) -> str | None:
        """Create the first admin if there are no users yet. Returns its token."""
        if self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return None
        token = auth.create_user(self.conn, "admin", "admin")
        self.audit.record("system", "user.created", username="admin", role="admin", bootstrap=True)
        return token

    def create_user(self, token: str | None, username: str, role: str, rotate: bool = False) -> str:
        admin = self._user(token, "users.manage")
        new = auth.create_user(self.conn, username, role, rotate=rotate)
        self.audit.record(admin.username, "user.rotated" if rotate else "user.created", username=username, role=role)
        return new

    def deactivate_user(self, token: str | None, username: str) -> bool:
        admin = self._user(token, "users.manage")
        ok = auth.deactivate(self.conn, username)
        self.audit.record(admin.username, "user.deactivated", username=username, found=ok)
        return ok

    # ------------------------------------------------------------ runs
    def start_run(self, token: str | None) -> dict:
        user = self._user(token, "run.start")
        run_id = datetime.now(timezone.utc).strftime("RUN-%Y%m%d-%H%M%S-") + secrets.token_hex(2)
        self.conn.execute("INSERT INTO runs (run_id, started_by, started_at, status) VALUES (?,?,?,?)",
                          (run_id, user.username, _now(), "running"))
        self.audit.record(user.username, "run.started", run_id,
                          llm_provider=self.settings.llm_provider, intel_mode=self.settings.intel_mode,
                          integrations=self.settings.integrations)
        try:
            out = self.app.invoke({"run_id": run_id, "started_by": user.username, "metrics": {}}, self._cfg(run_id))
        except Exception as e:
            self.conn.execute("UPDATE runs SET status='failed', finished_at=? WHERE run_id=?", (_now(), run_id))
            self.audit.record("agent", "run.failed", run_id, error=f"{type(e).__name__}: {e}"[:500])
            raise
        pending = out["__interrupt__"][0].value
        self.conn.execute("UPDATE runs SET status='awaiting_approval', summary_json=?, metrics_json=? WHERE run_id=?",
                          (json.dumps(pending), json.dumps(out.get("metrics", {})), run_id))
        self.audit.record("agent", "approval.requested", run_id, tasks=len(pending["tasks"]))
        return pending

    def pending(self, token: str | None, run_id: str) -> dict:
        self._user(token, "run.view")
        run = self._run(run_id)
        if run["status"] != "awaiting_approval":
            raise RunError(f"{run_id} is {run['status']}, not awaiting approval")
        return json.loads(run["summary_json"])

    def decide(self, token: str | None, run_id: str, approve: list[str] | None = None,
               reject: dict[str, str] | None = None, comment: str = "") -> dict:
        """approve=None means approve every task not listed in reject."""
        user = self._user(token, "run.approve")
        run = self._run(run_id)
        if run["status"] != "awaiting_approval":
            raise RunError(f"{run_id} is {run['status']}, not awaiting approval")
        if user.username == run["started_by"]:
            self.audit.record(user.username, "approval.denied", run_id, reason="four-eyes: approver started this run")
            raise auth.Forbidden("the person who started a run cannot approve it (four-eyes rule)")

        ids = [t["task_id"] for t in json.loads(run["summary_json"])["tasks"]]
        reject = dict(reject or {})
        unknown = (set(approve or []) | set(reject)) - set(ids)
        if unknown:
            raise RunError(f"unknown task id(s): {sorted(unknown)}")
        if approve is None:
            approved = [i for i in ids if i not in reject]
        else:
            approved = [i for i in ids if i in set(approve)]
            for i in ids:
                if i not in approved and i not in reject:
                    reject[i] = "not selected for approval"
        decision = {"approver": user.username, "at": _now(), "approved": approved,
                    "rejected": reject, "comment": comment}
        self.audit.record(user.username, "approval.decided", run_id, approved=approved, rejected=reject, comment=comment)

        try:
            out = self.app.invoke(Command(resume=decision), self._cfg(run_id))
        except Exception as e:
            self.conn.execute("UPDATE runs SET status='failed', finished_at=? WHERE run_id=?", (_now(), run_id))
            self.audit.record("agent", "run.failed", run_id, error=f"{type(e).__name__}: {e}"[:500])
            raise
        self.conn.execute(
            "UPDATE runs SET status='completed', decided_by=?, finished_at=?, metrics_json=?, report_path=? WHERE run_id=?",
            (user.username, _now(), json.dumps(out.get("metrics", {})), out.get("report_path"), run_id))
        self.audit.record("agent", "run.completed", run_id, tickets=out.get("tickets"))
        return out

    def runs(self, token: str | None) -> list[dict]:
        self._user(token, "run.view")
        return [dict(r) for r in self.conn.execute(
            "SELECT run_id, started_by, started_at, status, decided_by, finished_at, report_path "
            "FROM runs ORDER BY started_at DESC")]

    def run_state(self, token: str | None, run_id: str) -> dict:
        self._user(token, "run.view")
        self._run(run_id)
        return self.app.get_state(self._cfg(run_id)).values
