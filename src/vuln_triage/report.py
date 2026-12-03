"""Markdown run report: what was found, decided, ticketed, and how the AI behaved."""

from __future__ import annotations

from collections import Counter
from pathlib import Path


def _md(v) -> str:
    return str(v if v is not None else "-").replace("|", "\\|")


def write(state: dict, metrics: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = state["run_id"]
    tasks = state["tasks"]
    drafts = state["drafts"]
    d = state["decision"]
    tix = {t["task_id"]: t for t in state.get("tickets", [])}
    scored = state["scored"]
    src = state["intel_summary"]
    llm = metrics.get("llm", {})

    appl = Counter(s["applicability"]["status"] for s in scored)
    pri = Counter(t["priority"] for t in tasks if t["kind"] != "false_positive")

    L = [f"# Vulnerability triage report: {run_id}", ""]
    L += [f"Started by **{state['started_by']}**, decided by **{d['approver']}** at {d['at']}."
          + (f" Comment: _{d['comment']}_" if d.get("comment") else ""), ""]
    L += ["## Summary", ""]
    L += [f"- {len(scored)} scanner findings on {len({s['finding']['host'] for s in scored})} hosts "
          f"became {len(tasks)} tasks."]
    L += [f"- Applicability: {appl.get('affected', 0)} affected, {appl.get('not_affected', 0)} false positive(s), "
          f"{appl.get('unverified', 0)} unverified, {appl.get('asset_unknown', 0)} on hosts missing from the CMDB."]
    L += ["- Tasks by priority: " + ", ".join(f"{p}: {pri.get(p, 0)}" for p in ("P1", "P2", "P3", "P4"))]
    created = sum(1 for t in tix.values() if t["action"] == "created")
    commented = sum(1 for t in tix.values() if t["action"] == "commented")
    rejected = sum(1 for t in tix.values() if t["action"] == "rejected")
    errors = sum(1 for t in tix.values() if t["action"] == "error")
    L += [f"- Jira: {created} created, {commented} existing ticket(s) updated, {rejected} rejected by approver"
          + (f", **{errors} failed**" if errors else "") + "."]
    L += [""]

    L += ["## Tasks", "", "| Task | Priority | Host | Product | Installed → Target | CVEs | Outcome |",
          "|---|---|---|---|---|---|---|"]
    for t in tasks:
        r = tix.get(t["task_id"], {})
        outcome = {"created": f"created {r.get('key')}", "commented": f"updated {r.get('key')}",
                   "rejected": f"rejected: {r.get('reason') or '-'}", "error": f"ERROR {r.get('error')}"}.get(r.get("action"), "-")
        prod = t["facts"].get("product_name") or t["product"] or "-"
        kind = "" if t["kind"] == "patch" else f" ({t['kind'].replace('_', ' ')})"
        L.append(f"| {t['task_id']} | {_md(t['priority'])} | {t['host']} | {_md(prod)}{kind} | "
                 f"{_md(t['installed_version'])} → {_md(t['target_version'])} | {', '.join(t['cves'])} | {_md(outcome)} |")
    L += [""]

    flagged = [(t["task_id"], f) for t in tasks for f in drafts[t["task_id"]]["analyst_flags"]]
    if flagged:
        L += ["## Flags for a human", ""] + [f"- **{tid}**: {_md(f)}" for tid, f in flagged] + [""]

    L += ["## AI behaviour", ""]
    L += [f"- Writer: `{llm.get('provider')}`; {llm.get('calls', 0)} call(s), "
          f"{llm.get('prompt_tokens', 0)} prompt + {llm.get('completion_tokens', 0)} completion tokens."]
    L += [f"- {llm.get('drafts_passed_first_try', 0)}/{len(tasks)} drafts passed the guardrails first time; "
          f"{llm.get('retries', 0)} retried, {llm.get('fallbacks', 0)} fell back to the template."]
    L += [f"- Guardrail violations caught: {llm.get('guardrail_violations', 0)}. "
          f"Inputs flagged for possible prompt injection: {llm.get('injection_flags', 0)}."]
    viol = [(r["task_id"], v) for r in state["llm_records"] for v in r["violations"]]
    for tid, v in viol[:15]:
        L.append(f"  - {tid}: {_md(v)}")
    L += ["- The model wrote ticket prose only. Priority, due dates, target versions and CVE lists come from code."]
    L += [""]

    L += ["## Data sources", ""]
    L += [f"- NVD: " + ", ".join(f"{n} from {m}" for m, n in src["nvd"].items()), f"- EPSS: {src['epss']}",
          f"- CISA KEV: {src['kev']} (catalog {src['kev_catalog_version']})"]
    if src.get("kev_status_unknown"):
        L += [f"- KEV status unknown (not in snapshot): {', '.join(src['kev_status_unknown'])}"]
    L += [""]

    L += ["## Timing", "", "| Step | ms |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in metrics.get("node_ms", {}).items()]
    L += ["", "_Time spent waiting at the approval step is not included._", ""]

    path = out_dir / f"{run_id}.md"
    path.write_text("\n".join(L), "utf-8")
    return path
