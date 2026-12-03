"""The LangGraph workflow.

fetch_findings -> load_assets -> gather_intel -> assess_and_score -> build_tasks
  -> draft_tickets -> approval (pauses here for a human) -> create_tickets -> write_report

State is checkpointed to SQLite after every step, so a run can sit at the
approval step for days and be resumed from another process.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from . import applicability, report, scoring, tickets
from .enrich import draft_all
from .models import Asset, CveIntel, Finding, PatchTask, TicketDraft
from .tasks import build_tasks


class State(TypedDict, total=False):
    run_id: str
    started_by: str
    findings: list[dict]
    assets: dict[str, dict]
    intel: dict[str, dict]
    intel_summary: dict
    scored: list[dict]
    tasks: list[dict]
    drafts: dict[str, dict]
    llm_records: list[dict]
    decision: dict
    tickets: list[dict]
    report_path: str
    metrics: dict[str, Any]


def _metrics(state: State, node: str, t0: float, **extra) -> dict:
    m = dict(state.get("metrics") or {})
    m.setdefault("node_ms", {})[node] = int((time.perf_counter() - t0) * 1000)
    m.update(extra)
    return m


def build(deps) -> StateGraph:
    """deps provides: qualys, cmdb, jira, intel, llm, audit, settings."""

    def fetch_findings(state: State) -> State:
        t0 = time.perf_counter()
        findings = deps.qualys.findings()
        deps.audit.record("agent", "scan.fetched", state["run_id"],
                          hosts=len({f.host for f in findings}), findings=len(findings))
        return {"findings": [f.model_dump() for f in findings], "metrics": _metrics(state, "fetch_findings", t0)}

    def load_assets(state: State) -> State:
        t0 = time.perf_counter()
        assets = deps.cmdb.assets()
        deps.audit.record("agent", "cmdb.loaded", state["run_id"], assets=len(assets))
        return {"assets": {k: v.model_dump() for k, v in assets.items()}, "metrics": _metrics(state, "load_assets", t0)}

    def gather_intel(state: State) -> State:
        t0 = time.perf_counter()
        intel, summary = deps.intel.gather([f["cve"] for f in state["findings"]])
        deps.audit.record("agent", "intel.gathered", state["run_id"], cves=len(intel), sources=summary)
        return {"intel": {k: v.model_dump() for k, v in intel.items()}, "intel_summary": summary,
                "metrics": _metrics(state, "gather_intel", t0)}

    def assess_and_score(state: State) -> State:
        t0 = time.perf_counter()
        assets = {k: Asset(**v) for k, v in state["assets"].items()}
        intel = {k: CveIntel(**v) for k, v in state["intel"].items()}
        scored = []
        for fd in state["findings"]:
            f = Finding(**fd)
            asset = assets.get(f.host)
            appl = applicability.assess(f, asset, intel[f.cve])
            scored.append(scoring.score(f, appl, intel[f.cve], asset))
        deps.audit.record("agent", "findings.scored", state["run_id"],
                          applicability=dict(Counter(s.applicability.status for s in scored)),
                          priority=dict(Counter(str(s.priority) for s in scored)),
                          policy=scoring.POLICY)
        return {"scored": [s.model_dump() for s in scored], "metrics": _metrics(state, "assess_and_score", t0)}

    def build_tasks_node(state: State) -> State:
        from .models import ScoredFinding

        t0 = time.perf_counter()
        scored = [ScoredFinding(**s) for s in state["scored"]]
        assets = {k: Asset(**v) for k, v in state["assets"].items()}
        intel = {k: CveIntel(**v) for k, v in state["intel"].items()}
        tasks = build_tasks(scored, assets, intel)
        deps.audit.record("agent", "tasks.built", state["run_id"], tasks=len(tasks),
                          by_kind=dict(Counter(t.kind for t in tasks)))
        return {"tasks": [t.model_dump() for t in tasks], "metrics": _metrics(state, "build_tasks", t0)}

    def draft_tickets(state: State) -> State:
        t0 = time.perf_counter()
        drafts, records, updated = {}, [], []
        tasks = [PatchTask(**td) for td in state["tasks"]]
        results = draft_all(tasks, deps.llm, deps.settings.llm_concurrency)
        for task, (draft, rec) in zip(tasks, results):
            drafts[task.task_id] = draft.model_dump()
            records.append(rec)
            updated.append(task.model_dump())  # analyst_flags may have grown
            deps.audit.record("agent", "ticket.drafted", state["run_id"], **rec)
        llm = {
            "provider": deps.llm.name,
            "calls": sum(r["attempts"] for r in records),
            "prompt_tokens": sum(r["prompt_tokens"] for r in records),
            "completion_tokens": sum(r["completion_tokens"] for r in records),
            "drafts_passed_first_try": sum(1 for r in records if r["attempts"] == 1 and not r["fallback"]),
            "retries": sum(max(0, r["attempts"] - 1) for r in records),
            "fallbacks": sum(1 for r in records if r["fallback"]),
            "guardrail_violations": sum(len(r["violations"]) for r in records),
            "injection_flags": sum(1 for r in records if r["injection_hits"]),
        }
        return {"drafts": drafts, "llm_records": records, "tasks": updated,
                "metrics": _metrics(state, "draft_tickets", t0, llm=llm)}

    def approval(state: State) -> State:
        # Runs again on resume, so nothing above interrupt() may have side effects.
        decision = interrupt({
            "run_id": state["run_id"],
            "tasks": [{
                "task_id": t["task_id"], "kind": t["kind"], "priority": t["priority"], "host": t["host"],
                "product": t["facts"].get("product_name") or t["product"],
                "installed": t["installed_version"], "target": t["target_version"], "cves": t["cves"],
                "summary": state["drafts"][t["task_id"]]["summary"],
                "flags": state["drafts"][t["task_id"]]["analyst_flags"],
            } for t in state["tasks"]],
        })
        ids = {t["task_id"] for t in state["tasks"]}
        approved = set(decision.get("approved", []))
        rejected = set(decision.get("rejected", {}))
        if not approved <= ids or not rejected <= ids or approved & rejected or (approved | rejected) != ids:
            raise ValueError("decision must approve or reject every task exactly once")
        return {"decision": decision}

    def create_tickets(state: State) -> State:
        t0 = time.perf_counter()
        d = state["decision"]
        recs = {r["task_id"]: r for r in state["llm_records"]}
        results = []
        for task in state["tasks"]:
            tid = task["task_id"]
            if tid not in d["approved"]:
                results.append({"task_id": tid, "action": "rejected", "reason": d["rejected"].get(tid, "")})
                continue
            draft = TicketDraft(**state["drafts"][tid]).model_dump()
            try:
                res = tickets.upsert(deps.jira, task, draft, state["run_id"], d, recs.get(tid, {}))
            except Exception as e:  # one failed ticket must not lose the rest
                res = {"task_id": tid, "action": "error", "error": f"{type(e).__name__}: {e}"[:300]}
            results.append(res)
            deps.audit.record("agent", f"jira.{res['action']}", state["run_id"], **res)
        return {"tickets": results, "metrics": _metrics(state, "create_tickets", t0)}

    def write_report(state: State) -> State:
        t0 = time.perf_counter()
        metrics = _metrics(state, "write_report", t0)
        path = report.write(state, metrics, deps.settings.reports_dir)
        deps.audit.record("agent", "report.written", state["run_id"], path=str(path))
        return {"report_path": str(path), "metrics": metrics}

    g = StateGraph(State)
    steps = [("fetch_findings", fetch_findings), ("load_assets", load_assets), ("gather_intel", gather_intel),
             ("assess_and_score", assess_and_score), ("build_tasks", build_tasks_node),
             ("draft_tickets", draft_tickets), ("approval", approval), ("create_tickets", create_tickets),
             ("write_report", write_report)]
    for name, fn in steps:
        g.add_node(name, fn)
    g.add_edge(START, steps[0][0])
    for (a, _), (b, _) in zip(steps, steps[1:]):
        g.add_edge(a, b)
    g.add_edge(steps[-1][0], END)
    return g
