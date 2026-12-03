"""Command line: triage --help"""

from __future__ import annotations

import functools
import os
import sys
import textwrap
from pathlib import Path
from typing import Optional

import typer

from . import auth
from .service import RunError, TriageService

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Vulnerability triage agent: scan -> prioritise -> human approval -> Jira -> audit.")
users_app = typer.Typer(no_args_is_help=True, help="Manage users and tokens (admin).")
audit_app = typer.Typer(no_args_is_help=True, help="Inspect and verify the audit log.")
app.add_typer(users_app, name="users")
app.add_typer(audit_app, name="audit")

# Windows consoles may not support characters like "→"; never crash on output.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(errors="replace")

TokenOpt = typer.Option(None, "--token", "-t", envvar="TRIAGE_TOKEN", help="Your API token (or set TRIAGE_TOKEN).")


def _svc() -> TriageService:
    return TriageService(progress=lambda m: typer.secho(f"  … {m}", fg="bright_black", err=True))


def _fail(msg: str) -> None:
    typer.secho(msg, fg="red", err=True)
    raise typer.Exit(1)


def _guard(fn):
    @functools.wraps(fn)  # keeps the signature so Typer still sees the options
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except auth.AuthError as e:
            _fail(f"Authentication failed: {e}")
        except auth.Forbidden as e:
            _fail(f"Not allowed: {e}")
        except RunError as e:
            _fail(str(e))
    return wrapper


def _print_tasks(payload: dict) -> None:
    color = {"P1": "red", "P2": "yellow", "P3": "cyan", "P4": "white", None: "bright_black"}
    typer.echo("")
    for t in payload["tasks"]:
        pri = t["priority"] or "--"
        kind = "" if t["kind"] == "patch" else f"[{t['kind'].replace('_', ' ')}] "
        typer.secho(f"{t['task_id']}  {pri:3} ", fg=color[t["priority"]], bold=True, nl=False)
        typer.echo(f"{kind}{t['summary']}")
        detail = (f"{t['host']} · {t['product'] or '-'} {t['installed'] or ''} → {t['target'] or '(see advisory)'}"
                  f" · {', '.join(t['cves'])}")
        typer.secho(textwrap.fill(detail, 110, initial_indent=" " * 6, subsequent_indent=" " * 8), fg="bright_black")
        for f in t["flags"]:
            typer.secho(textwrap.fill(f, 110, initial_indent="      ! ", subsequent_indent=" " * 8), fg="magenta")
    typer.echo("")


# ---------------------------------------------------------------- setup
@app.command()
@_guard
def init(demo: bool = typer.Option(False, help="Also create demo users alice (analyst) and bob (approver).")):
    """Create the database and the first admin user."""
    svc = _svc()
    token = svc.bootstrap_admin()
    if token is None:
        typer.echo("Already initialised (users exist). Use `triage users create` to add more.")
        return
    typer.secho("Created admin. Save these tokens now; they are not shown again.\n", fg="green")
    typer.echo(f"  admin  (admin)    {token}")
    if demo:
        typer.echo(f"  alice  (analyst)  {svc.create_user(token, 'alice', 'analyst')}")
        typer.echo(f"  bob    (approver) {svc.create_user(token, 'bob', 'approver')}")
    typer.echo("\nPowerShell:  $env:TRIAGE_TOKEN = \"<token>\"    bash:  export TRIAGE_TOKEN=<token>")


@users_app.command("create")
@_guard
def users_create(username: str, role: str = typer.Option(..., help="analyst | approver | admin"),
                 rotate: bool = typer.Option(False, help="Issue a new token for an existing user."),
                 token: Optional[str] = TokenOpt):
    new = _svc().create_user(token, username, role, rotate=rotate)
    typer.echo(f"{username} ({role}) token: {new}\nShown once; store it securely.")


@users_app.command("deactivate")
@_guard
def users_deactivate(username: str, token: Optional[str] = TokenOpt):
    ok = _svc().deactivate_user(token, username)
    typer.echo("deactivated" if ok else "no such user")


# ---------------------------------------------------------------- runs
@app.command()
@_guard
def run(token: Optional[str] = TokenOpt):
    """Pull findings, prioritise, draft tickets, then stop for approval."""
    svc = _svc()
    typer.echo(f"Writer: {svc.deps.llm.name} · intel: {svc.settings.intel_mode} · integrations: {svc.settings.integrations}")
    payload = svc.start_run(token)
    _print_tasks(payload)
    typer.secho(f"Run {payload['run_id']} is waiting for approval.", fg="green", bold=True)
    typer.echo(f"An approver reviews it with:  triage approve {payload['run_id']} --all  "
               f"(or --only T01,T02 / --reject T05 --reason \"...\")")


@app.command()
@_guard
def review(run_id: str, token: Optional[str] = TokenOpt):
    """Show the tasks waiting for approval in a run."""
    _print_tasks(_svc().pending(token, run_id))


@app.command()
@_guard
def approve(run_id: str,
            all_: bool = typer.Option(False, "--all", help="Approve every task not listed with --reject."),
            only: Optional[str] = typer.Option(None, help="Comma-separated task IDs to approve; the rest are rejected."),
            reject: list[str] = typer.Option([], help="Task ID to reject (repeatable)."),
            reason: str = typer.Option("rejected by approver", help="Reason recorded for --reject."),
            comment: str = typer.Option("", help="Comment stored with the decision."),
            token: Optional[str] = TokenOpt):
    """Approve/reject tasks and resume the run: tickets, report, audit."""
    if not all_ and not only and not reject:
        _fail("Say what to approve: --all, --only T01,T02, or --reject T05 (approves the rest).")
    approve_ids = [x.strip() for x in only.split(",")] if only else None
    out = _svc().decide(token, run_id, approve=approve_ids, reject={r: reason for r in reject}, comment=comment)
    for t in out["tickets"]:
        msg = {"created": f"created {t.get('key')}", "commented": f"updated {t.get('key')} (already open)",
               "rejected": "rejected", "error": f"ERROR: {t.get('error')}"}[t["action"]]
        typer.echo(f"  {t['task_id']}: {msg}")
    typer.secho(f"\nReport: {out['report_path']}", fg="green")


@app.command()
@_guard
def runs(token: Optional[str] = TokenOpt):
    """List runs."""
    for r in _svc().runs(token):
        typer.echo(f"{r['run_id']}  {r['status']:18} by {r['started_by']:8} decided by {r['decided_by'] or '-':8} "
                   f"{r['report_path'] or ''}")


@app.command()
@_guard
def report(run_id: str, token: Optional[str] = TokenOpt):
    """Print a run's report."""
    state = _svc().run_state(token, run_id)
    if not state.get("report_path"):
        _fail("No report yet (run not approved).")
    typer.echo(Path(state["report_path"]).read_text("utf-8"))


@app.command()
@_guard
def ticket(key: str, token: Optional[str] = TokenOpt):
    """Show a Jira ticket as the agent wrote it."""
    svc = _svc()
    svc._user(token, "run.view")
    issue = svc.deps.jira.get(key)
    f = issue["fields"]
    typer.secho(f"{issue['key']}  [{f.get('priority', {}).get('name', '-')}]  {f['summary']}", bold=True)
    typer.echo(f"labels: {', '.join(f.get('labels', []))} · due: {f.get('duedate')} · status: {f['status']['name']}\n")
    typer.echo(f["description"])
    for c in f["comment"]["comments"]:
        typer.secho(f"\n[comment {c['created']}] {c['body']}", fg="bright_black")


# ---------------------------------------------------------------- audit
@audit_app.command("verify")
@_guard
def audit_verify(token: Optional[str] = TokenOpt):
    """Check the hash chain: detects edited or deleted entries."""
    svc = _svc()
    svc._user(token, "audit.view")
    ok, n, bad = svc.audit.verify()
    if ok:
        typer.secho(f"OK: {n} entries, hash chain intact.", fg="green")
    else:
        _fail(f"TAMPERED: chain breaks at entry id {bad} (checked {n}).")


@audit_app.command("show")
@_guard
def audit_show(run_id: Optional[str] = typer.Option(None, "--run"), token: Optional[str] = TokenOpt):
    svc = _svc()
    svc._user(token, "audit.view")
    for e in svc.audit.entries(run_id):
        typer.echo(f"{e['id']:4} {e['ts']} {e['actor']:10} {e['action']:20} {e['detail'][:110]}")


@audit_app.command("export")
@_guard
def audit_export(path: Path, run_id: Optional[str] = typer.Option(None, "--run"), token: Optional[str] = TokenOpt):
    svc = _svc()
    svc._user(token, "audit.view")
    n = svc.audit.export_jsonl(path, run_id)
    typer.echo(f"wrote {n} entries to {path}")


# ---------------------------------------------------------------- eval + demo
@app.command("eval")
def eval_cmd(labels: Path = typer.Option(Path(__file__).resolve().parents[2] / "eval" / "labels.json"),
             llm: bool = typer.Option(False, "--llm", help="Also draft every task with the configured LLM."),
             save: Optional[Path] = typer.Option(None, "--save", help="Also write the output to this file (UTF-8).")):
    """Compare the agent's applicability + priority with hand labels; red-team the guardrails."""
    import contextlib
    import io

    from .evaluate import run_eval

    if save is None:
        raise typer.Exit(run_eval(labels, with_llm=llm))

    class _Tee(io.TextIOBase):  # print live and keep a copy (PowerShell's Tee-Object writes UTF-16)
        def __init__(self, out):
            self.out = out  # the stream active now, not sys.__stdout__ (absent under pytest on Windows)
            self.buf = io.StringIO()

        def write(self, s):
            self.out.write(s)
            self.out.flush()
            return self.buf.write(s)

    tee = _Tee(sys.stdout)
    with contextlib.redirect_stdout(tee):
        code = run_eval(labels, with_llm=llm)
    save.parent.mkdir(parents=True, exist_ok=True)
    save.write_text(tee.buf.getvalue(), encoding="utf-8")
    typer.echo(f"saved to {save}")
    raise typer.Exit(code)


@app.command()
def demo():
    """Full walkthrough in a fresh data dir: alice runs, bob approves, then a re-run and a tamper test."""
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="triage-demo-"))
    os.environ["TRIAGE_DATA_DIR"] = str(tmp)
    os.environ["MOCK_JIRA_STORE"] = str(tmp / "mock_jira.json")
    os.environ.setdefault("INTEL_MODE", "snapshot")  # fast + reproducible; export INTEL_MODE=live to override
    svc = _svc()
    admin = svc.bootstrap_admin()
    alice = svc.create_user(admin, "alice", "analyst")
    bob = svc.create_user(admin, "bob", "approver")
    typer.secho(f"Data dir: {tmp}\nWriter: {svc.deps.llm.name} · intel: {svc.settings.intel_mode}\n", fg="bright_black")

    typer.secho("1) alice (analyst) starts a run", bold=True)
    payload = svc.start_run(alice)
    _print_tasks(payload)
    rid = payload["run_id"]

    typer.secho("2) alice tries to approve her own run", bold=True)
    try:
        svc.decide(alice, rid, approve=None)
    except auth.Forbidden as e:
        typer.secho(f"   blocked: {e}\n", fg="yellow")

    fp = [t["task_id"] for t in payload["tasks"] if t["kind"] == "false_positive"][:1]
    typer.secho(f"3) bob (approver) approves everything except {fp or 'nothing'}", bold=True)
    out = svc.decide(bob, rid, approve=None, reject={i: "keep scanner exception under review" for i in fp},
                     comment="Approved for this week's patch window")
    created = [t for t in out["tickets"] if t["action"] == "created"]
    typer.echo(f"   {len(created)} Jira tickets created; report: {out['report_path']}\n")

    typer.secho("4) a second run finds the same issues: open tickets get a comment, not duplicates", bold=True)
    p2 = svc.start_run(alice)
    out2 = svc.decide(bob, p2["run_id"], approve=None)
    typer.echo("   " + ", ".join(f"{t['task_id']}:{t['action']}" for t in out2["tickets"][:6]) + ", ...\n")

    typer.secho("5) audit log", bold=True)
    ok, n, _ = svc.audit.verify()
    typer.echo(f"   {n} entries, chain intact: {ok}")
    import sqlite3

    raw = sqlite3.connect(svc.settings.db_path)
    raw.execute("DROP TRIGGER audit_no_update")  # simulate someone bypassing the app
    raw.execute("UPDATE audit SET detail = '{}' WHERE id = 5")
    raw.commit()
    ok, n, bad = svc.audit.verify()
    typer.secho(f"   after editing entry 5 directly in SQLite: chain intact: {ok}, breaks at id {bad}", fg="yellow")

    typer.secho(f"\nSample ticket ({created[0]['key']}):\n", bold=True)
    issue = svc.deps.jira.get(created[0]["key"])
    typer.echo(issue["fields"]["summary"] + "\n\n" + issue["fields"]["description"])
    typer.secho(f"\nFull report: {out['report_path']}", fg="green")
    svc.close()
    if os.environ.get("TRIAGE_DEMO_CLEANUP") == "1":
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    app()
