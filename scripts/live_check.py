"""End-to-end check against real systems, with an evidence file you can commit.

Runs the full workflow over HTTP with whatever QUALYS_URL / CMDB_URL / JIRA_URL point at:
run -> approve all -> re-run -> approve (should comment, not duplicate) -> read a ticket back
from Jira -> verify the audit chain. Writes eval/results/live-check-<UTC date>.md with the
results. Hostnames are masked and no credentials or tokens are written.

    INTEGRATIONS=http python scripts/live_check.py

Uses a separate data folder, so your normal data/ is untouched.
"""

from __future__ import annotations

import os
import re
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

STAMP = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
os.environ["TRIAGE_DATA_DIR"] = str(ROOT / "data" / f"live-check-{STAMP}")
os.environ["MOCK_JIRA_STORE"] = str(ROOT / "data" / f"live-check-{STAMP}" / "mock_jira.json")

from vuln_triage.config import get_settings  # noqa: E402
from vuln_triage.integrations.jira import PRIORITY_NAMES  # noqa: E402
from vuln_triage.service import TriageService  # noqa: E402


def describe(url: str) -> tuple[str, str]:
    """(mode, masked host) for the evidence file."""
    host = urlparse(url).hostname or url
    if host in ("127.0.0.1", "localhost"):
        return "mock (local FastAPI)", host
    masked = re.sub(r"^[^.]+", "<instance>", host)
    return "LIVE", masked


def main() -> int:
    s = get_settings()
    if s.integrations != "http":
        sys.exit("Set INTEGRATIONS=http (see README) so the agent calls real URLs.")
    systems = {"Qualys": s.qualys_url, "ServiceNow CMDB": s.cmdb_url, "Jira": s.jira_url}
    print("Systems:")
    for name, url in systems.items():
        print(f"  {name:16} {describe(url)[0]:20} {url}")

    checks: list[tuple[str, bool, str]] = []
    facts: dict = {}
    t0 = time.perf_counter()
    svc = TriageService(progress=lambda m: print(f"  … {m}"))
    try:
        admin = svc.bootstrap_admin()
        alice = svc.create_user(admin, "alice", "analyst")
        bob = svc.create_user(admin, "bob", "approver")

        assets = svc.deps.cmdb.assets()
        n_sw = sum(len(a.software) for a in assets.values())
        facts["assets"] = (f"{len(assets)} servers, {n_sw} software installs "
                           f"(from {svc.deps.cmdb.software_model})")
        checks.append(("CMDB: assets loaded", len(assets) > 0, facts["assets"]))
        build = assets.get("srv-build-01")
        checks.append(("CMDB: custom field u_produces_artifacts read", bool(build and build.produces_artifacts),
                       "srv-build-01 produces_artifacts = " + str(build.produces_artifacts if build else None)))

        print("\nRun 1 (alice) ...")
        p1 = svc.start_run(alice)
        out1 = svc.decide(bob, p1["run_id"], comment="live check")
        created = [t for t in out1["tickets"] if t["action"] == "created"]
        errors = [t for t in out1["tickets"] if t["action"] == "error"]
        dropped = sorted({f for t in created for f in t.get("dropped_fields", [])})
        facts["tasks"] = len(p1["tasks"])
        facts["created"] = [t["key"] for t in created]
        checks.append(("Jira: tickets created", len(created) == len(p1["tasks"]) and not errors,
                       f"{len(created)}/{len(p1['tasks'])} created" + (f"; errors: {errors[:2]}" if errors else "")))
        if dropped:  # a project setting, not a failure: recorded so the evidence is complete
            checks.append(("Jira: note", True,
                           f"this project doesn't allow {dropped} on create; tickets were created without them"))

        xz = next((t for t in p1["tasks"] if "CVE-2024-3094" in t["cves"]), None)
        checks.append(("Policy: xz on build host is P1 (needs CMDB tag + NVD CWE)", bool(xz and xz["priority"] == "P1"),
                       f"xz task priority = {xz['priority'] if xz else 'not found'}"))

        if created:
            issue = svc.deps.jira.get(created[0]["key"])
            f = issue["fields"]
            task = next(t for t in p1["tasks"] if t["task_id"] == created[0]["task_id"])
            want_pri = PRIORITY_NAMES.get(task["priority"])
            got_pri = (f.get("priority") or {}).get("name")
            checks.append(("Jira: read-back matches (summary, labels, priority)",
                           f["summary"] and "vuln-triage" in f.get("labels", []) and (got_pri == want_pri or "priority" in dropped),
                           f"{created[0]['key']}: priority {got_pri}, labels {len(f.get('labels', []))}, due {f.get('duedate')}"))

        print("\nRun 2 (re-detect) ...")
        p2 = svc.start_run(alice)
        out2 = svc.decide(bob, p2["run_id"], comment="live check re-run")
        actions = [t["action"] for t in out2["tickets"]]
        checks.append(("Jira: re-run comments instead of duplicating (search/jql)",
                       actions.count("commented") == len(created) and "created" not in actions,
                       f"{actions.count('commented')} commented, {actions.count('created')} created"))

        ok, n, _ = svc.audit.verify()
        checks.append(("Audit: hash chain intact", ok, f"{n} entries"))
        facts["writer"] = out1["metrics"].get("llm", {}).get("provider")
        facts["intel"] = svc.settings.intel_mode
    except Exception as e:  # record the failure in the evidence instead of hiding it
        checks.append(("Run completed without exceptions", False, f"{type(e).__name__}: {str(e)[:300]}"))
        traceback.print_exc()
    finally:
        svc.close()

    secs = time.perf_counter() - t0
    passed = all(ok for _, ok, _ in checks)
    L = [f"# Live integration check, {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", "",
         "Produced by `scripts/live_check.py`. Hostnames masked; no credentials recorded.", "",
         "| System | Mode | Host |", "|---|---|---|"]
    L += [f"| {name} | {describe(url)[0]} | `{describe(url)[1]}` |" for name, url in systems.items()]
    L += ["", "| Check | Result | Detail |", "|---|---|---|"]
    L += [f"| {c} | {'pass' if ok else '**FAIL**'} | {d.replace('|', '/')} |" for c, ok, d in checks]
    L += ["", f"- Tasks per run: {facts.get('tasks', '-')}; tickets created: {', '.join(facts.get('created', [])) or '-'}",
          f"- Ticket writer: `{facts.get('writer', '-')}`; threat intel: {facts.get('intel', '-')}",
          f"- Total time: {secs:.0f} s", "", f"**Overall: {'PASS' if passed else 'FAIL'}**", ""]
    out = ROOT / "eval" / "results" / f"live-check-{datetime.now(timezone.utc):%Y-%m-%d}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L), encoding="utf-8")
    print("\n" + "\n".join(L))
    print(f"Saved: {out}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
