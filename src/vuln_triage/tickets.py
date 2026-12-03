"""Turn an approved task + draft into a Jira issue (wiki markup), with dedup."""

from __future__ import annotations

import re

from .integrations.jira import JiraClient


def _esc(v) -> str:
    return str(v if v is not None else "-").replace("|", "\\|").replace("\n", " ")


def _slug(v: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (v or "none").lower()).strip("-")


def labels_for(task: dict) -> list[str]:
    labels = ["vuln-triage", f"asset-{_slug(task['host'])}", f"product-{_slug(task['product'])}", f"kind-{task['kind']}"]
    if any(c["kev"] for c in task["facts"]["cves"]):
        labels.append("kev")
    if task["kind"] == "false_positive":
        labels.append("scanner-exception")
    return labels


def description(task: dict, draft: dict, run_id: str, approval: dict, llm_record: dict) -> str:
    f = task["facts"]
    lines = ["h3. Why this matters", draft["risk_explanation"], ""]
    lines += ["h3. Remediation"] + [f"# {s}" for s in draft["remediation_steps"]] + [""]
    if draft.get("analyst_flags"):
        lines += ["h3. Check before acting"] + [f"* {_esc(x)}" for x in draft["analyst_flags"]] + [""]
    lines += [
        "h3. Facts (computed by code, not written by the model)",
        "||Field||Value||",
        f"|Host|{_esc(f['host'])} ({_esc(f['ip'])})|",
        f"|Environment / criticality|{_esc(f['environment'])} / {_esc(f['business_criticality'])}|",
        f"|Internet-facing|{_esc(f['internet_facing'])}|",
        f"|Owner group|{_esc(f['owner_group'])}|",
        f"|Product|{_esc(f.get('product_name') or f['product'])}|",
        f"|Installed version|{_esc(f['installed_version'])}|",
        f"|Target version|{_esc(f['target_version'])}|",
        f"|Target version basis|{_esc(f.get('target_version_note'))}|",
        f"|Priority / SLA|{_esc(f['priority'])} / {_esc(f['sla_days'])} days (due {_esc(f['due_date'])})|",
        "",
        "||CVE||CVSS||EPSS||KEV||Fixed in||Score||Why||",
    ]
    for c in f["cves"]:
        kev = "yes" + (" (ransomware)" if c["kev_ransomware"] else "") if c["kev"] else "no"
        epss = f"{c['epss']:.3f}" if c["epss"] is not None else "-"
        why = ", ".join(f"{k}+{v}" for k, v in c["score_breakdown"].items()) or "-"
        lines.append(f"|{c['cve']}|{_esc(c['cvss'])}|{epss}|{kev}|{_esc(c['fixed_in'])}|{c['score']}|{_esc(why)}|")
    lines += [
        "",
        f"_Drafted by vuln-triage-agent run {run_id} (writer: {llm_record.get('provider')}, "
        f"attempts: {llm_record.get('attempts')}, template fallback: {llm_record.get('fallback')}). "
        f"Approved by {approval['approver']} at {approval['at']}"
        + (f": {_esc(approval['comment'])}" if approval.get("comment") else "") + "._",
    ]
    return "\n".join(lines)


def upsert(jira: JiraClient, task: dict, draft: dict, run_id: str, approval: dict, llm_record: dict) -> dict:
    """Create the issue, or comment on an open one for the same asset+product."""
    labels = labels_for(task)
    existing = jira.find_open(labels[:3])  # vuln-triage + asset + product
    if existing:
        key = existing[0]["key"]
        cves = ", ".join(task["cves"])
        pri = task["priority"] or "none (scanner false positive)"
        jira.comment(key, (
            f"Re-detected in run {run_id}. Priority {pri}, CVEs: {cves}. "
            f"Target version: {task['facts']['target_version'] or 'see vendor advisory'}. "
            f"Approved by {approval['approver']}."
        ))
        return {"task_id": task["task_id"], "action": "commented", "key": key}
    issue = jira.create(
        summary=draft["summary"],
        description=description(task, draft, run_id, approval, llm_record),
        priority=task["priority"],
        labels=labels,
        due_date=task["facts"].get("due_date"),
    )
    out = {"task_id": task["task_id"], "action": "created", "key": issue["key"]}
    if issue.get("dropped_fields"):
        out["dropped_fields"] = issue["dropped_fields"]
    return out
