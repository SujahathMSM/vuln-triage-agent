import sqlite3

import pytest

from vuln_triage import auth
from vuln_triage.service import RunError, TriageService


@pytest.fixture
def svc():
    s = TriageService()
    yield s
    s.close()


@pytest.fixture
def tokens(svc):
    admin = svc.bootstrap_admin()
    return {"admin": admin, "alice": svc.create_user(admin, "alice", "analyst"),
            "bob": svc.create_user(admin, "bob", "approver")}


def test_full_run_with_partial_approval(svc, tokens):
    pending = svc.start_run(tokens["alice"])
    ids = [t["task_id"] for t in pending["tasks"]]
    assert len(ids) == 18
    out = svc.decide(tokens["bob"], pending["run_id"], approve=["T01", "T03"], comment="first wave")
    actions = {t["task_id"]: t["action"] for t in out["tickets"]}
    assert actions["T01"] == actions["T03"] == "created"
    assert sum(a == "rejected" for a in actions.values()) == 16
    issue = svc.deps.jira.get(next(t["key"] for t in out["tickets"] if t["task_id"] == "T03"))
    f = issue["fields"]
    assert f["priority"]["name"] == "Highest" and "kev" in f["labels"]
    assert "Approved by bob" in f["description"] and "first wave" in f["description"]
    assert svc.runs(tokens["alice"])[0]["status"] == "completed"


def test_roles_are_enforced(svc, tokens):
    with pytest.raises(auth.Forbidden):
        svc.start_run(tokens["bob"])  # approvers can't start runs
    rid = svc.start_run(tokens["alice"])["run_id"]
    with pytest.raises(auth.Forbidden):
        svc.decide(tokens["alice"], rid)  # analysts can't approve
    with pytest.raises(auth.AuthError):
        svc.start_run("vt_not-a-real-token")
    with pytest.raises(auth.Forbidden):
        svc.create_user(tokens["alice"], "mallory", "admin")


def test_four_eyes_even_for_admin(svc, tokens):
    rid = svc.start_run(tokens["admin"])["run_id"]
    with pytest.raises(auth.Forbidden, match="four-eyes"):
        svc.decide(tokens["admin"], rid)
    svc.decide(tokens["bob"], rid)  # a different person can


def test_deactivated_token_stops_working(svc, tokens):
    svc.deactivate_user(tokens["admin"], "alice")
    with pytest.raises(auth.AuthError):
        svc.start_run(tokens["alice"])


def test_tokens_are_stored_hashed(svc, tokens):
    rows = svc.conn.execute("SELECT token_hash FROM users").fetchall()
    assert all(tokens["alice"] not in r[0] for r in rows)
    assert all(len(r[0]) == 64 for r in rows)


def test_approval_survives_process_restart(tokens):
    """Start in one service instance, approve in a brand-new one (like a new CLI process)."""
    first = TriageService()
    rid = first.start_run(tokens["alice"])["run_id"]
    first.close()
    second = TriageService()
    assert second.pending(tokens["bob"], rid)["run_id"] == rid
    out = second.decide(tokens["bob"], rid)
    assert out["report_path"].endswith(f"{rid}.md")
    second.close()


def test_rerun_updates_open_tickets_instead_of_duplicating(svc, tokens):
    r1 = svc.start_run(tokens["alice"])
    svc.decide(tokens["bob"], r1["run_id"])
    r2 = svc.start_run(tokens["alice"])
    out = svc.decide(tokens["bob"], r2["run_id"])
    assert {t["action"] for t in out["tickets"]} == {"commented"}


def test_bad_decisions_rejected(svc, tokens):
    rid = svc.start_run(tokens["alice"])["run_id"]
    with pytest.raises(RunError, match="unknown task"):
        svc.decide(tokens["bob"], rid, approve=["T99"])
    svc.decide(tokens["bob"], rid)
    with pytest.raises(RunError, match="not awaiting approval"):
        svc.decide(tokens["bob"], rid)


def test_audit_chain_detects_tampering(svc, tokens):
    rid = svc.start_run(tokens["alice"])["run_id"]
    svc.decide(tokens["bob"], rid)
    ok, n, _ = svc.audit.verify()
    assert ok and n > 20
    actions = [e["action"] for e in svc.audit.entries(rid)]
    for expected in ("run.started", "intel.gathered", "ticket.drafted", "approval.requested",
                     "approval.decided", "jira.created", "run.completed"):
        assert expected in actions

    with pytest.raises(sqlite3.IntegrityError):
        svc.conn.execute("DELETE FROM audit WHERE id = 1")  # app-level: append-only trigger

    raw = sqlite3.connect(svc.settings.db_path)  # attacker bypassing the triggers
    raw.execute("DROP TRIGGER audit_no_update")
    raw.execute("UPDATE audit SET actor = 'someone-else' WHERE id = 3")
    raw.commit()
    ok, _, bad = svc.audit.verify()
    assert not ok and bad == 3


def test_failed_auth_is_audited(svc, tokens):
    with pytest.raises(auth.AuthError):
        svc.start_run("wrong")
    assert any(e["action"] == "auth.failed" for e in svc.audit.entries())
