import re

from typer.testing import CliRunner

from vuln_triage.cli import app

runner = CliRunner()


def test_cli_end_to_end():
    out = runner.invoke(app, ["init", "--demo"])
    assert out.exit_code == 0, out.output
    tok = {name: re.search(rf"{name}\s+\(\w+\)\s+(\S+)", out.output).group(1) for name in ("admin", "alice", "bob")}

    out = runner.invoke(app, ["run", "-t", tok["alice"]])
    assert out.exit_code == 0, out.output
    run_id = re.search(r"RUN-[\w-]+", out.output).group(0)

    assert runner.invoke(app, ["review", run_id, "-t", tok["bob"]]).exit_code == 0
    denied = runner.invoke(app, ["approve", run_id, "--all", "-t", tok["alice"]])
    assert denied.exit_code == 1 and "Not allowed" in denied.output

    out = runner.invoke(app, ["approve", run_id, "--only", "T01,T02", "--comment", "wave 1", "-t", tok["bob"]])
    assert out.exit_code == 0, out.output
    assert "T01: created VULN-1" in out.output and "T03: rejected" in out.output

    out = runner.invoke(app, ["ticket", "VULN-1", "-t", tok["bob"]])
    assert "Approved by bob" in out.output and "wave 1" in out.output
    assert "hash chain intact" in runner.invoke(app, ["audit", "verify", "-t", tok["admin"]]).output
    assert runner.invoke(app, ["run", "-t", "nope"]).exit_code == 1


def test_demo_and_eval_commands():
    out = runner.invoke(app, ["demo"])
    assert out.exit_code == 0, out.output
    assert "chain intact: False, breaks at id 5" in out.output
    out = runner.invoke(app, ["eval"])
    assert out.exit_code == 0 and "Gate (applicability 100% and all guardrail cases): PASS" in out.output


def test_eval_save_writes_utf8(tmp_path):
    out = tmp_path / "results" / "run.txt"
    assert runner.invoke(app, ["eval", "--save", str(out)]).exit_code == 0
    raw = out.read_bytes()
    assert not raw.startswith(b"\xff\xfe") and "30/32" in raw.decode("utf-8")
