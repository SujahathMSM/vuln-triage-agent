"""Group scored findings into patch tasks (one ticket = one thing to do).

A team patches software, not CVEs: four Apache CVEs on one host are one
upgrade. Grouping by (host, product) turns 32 findings into a short list of
work items, each with the version that fixes all of its CVEs.
"""

from __future__ import annotations

from datetime import date, timedelta

from .models import Asset, CveIntel, PatchTask, ScoredFinding
from .versions import V

_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, None: 9}
_KIND_ORDER = {"patch": 0, "cmdb_gap": 1, "false_positive": 2}


def _best_priority(items: list[ScoredFinding]):
    return min((s.priority for s in items), key=lambda p: _ORDER[p])


def _describe(r) -> str:
    """CPE match -> readable range, e.g. '>= 2.4.0, < 2.4.60' or '2.4.49'."""
    if r.version not in ("*", "-"):
        return r.version + (r.update if r.update not in ("*", "-", "") else "")
    parts = []
    if r.start_incl: parts.append(f">= {r.start_incl}")
    if r.start_excl: parts.append(f"> {r.start_excl}")
    if r.end_incl: parts.append(f"<= {r.end_incl}")
    if r.end_excl: parts.append(f"< {r.end_excl}")
    return ", ".join(parts)


def safe_target(product: str | None, candidates: list[str], cves: list[str],
                intel: dict[str, CveIntel]) -> tuple[str | None, list[str]]:
    """Smallest candidate version that is outside *every* vulnerable range of
    *every* CVE in the group, per NVD. Returns (version, still_vulnerable_cves).

    This stops the agent recommending e.g. OpenSSH 9.6 for a ticket that also
    contains CVE-2024-6387, which affects versions up to 9.8.
    """
    from .applicability import _range_hit

    if not product or not candidates:
        return None, cves
    still: list[str] = []
    for cand in sorted(set(candidates), key=V):
        still = [c for c in cves
                 if any(r.cpe_product == product and _range_hit(cand, r) for r in intel[c].affected)]
        if not still:
            return cand, []
    return None, still


def build_tasks(scored: list[ScoredFinding], assets: dict[str, Asset], intel: dict[str, CveIntel],
                today: date | None = None) -> list[PatchTask]:
    today = today or date.today()
    groups: dict[tuple, list[ScoredFinding]] = {}
    for s in scored:
        f, a = s.finding, s.applicability
        if a.status == "not_affected":
            key = ("false_positive", f.host, a.product or f"qid:{f.qid}")
        elif a.status == "asset_unknown":
            key = ("cmdb_gap", f.host, None)
        else:
            key = ("patch", f.host, a.product or f"qid:{f.qid}")
        groups.setdefault(key, []).append(s)

    tasks: list[PatchTask] = []
    for (kind, host, product), items in groups.items():
        asset = assets.get(host)
        cves = sorted({s.finding.cve for s in items})
        priority = _best_priority(items) if kind != "false_positive" else None
        sla = items[0].sla_days if priority is None else min(s.sla_days for s in items if s.priority == priority)
        installed = next((s.applicability.installed_version for s in items if s.applicability.installed_version), None)
        flags: list[str] = []
        target, target_note = None, None
        if kind == "patch":
            fixes = [s.applicability.fixed_in for s in items if s.applicability.fixed_in]
            target, uncovered = safe_target(product if product and not str(product).startswith("qid:") else None,
                                            fixes, cves, intel)
            if target:
                target_note = f"{target} is outside every vulnerable range listed in NVD for all {len(cves)} CVE(s)."
            elif uncovered:
                target_note = ("NVD data does not give one version that fixes everything; "
                               f"no derivable fix for {', '.join(uncovered)}. Take the target version from the vendor advisory.")
                flags.append(f"Target version unknown: check the vendor advisory for {', '.join(uncovered)}.")
        if any(s.finding.detection_type == "Potential" for s in items) and kind != "false_positive":
            flags.append("Includes 'Potential' (unconfirmed) scanner detections.")
        if any(s.applicability.status == "unverified" for s in items):
            flags.append("Installed version not verified against CMDB.")
        if any("override_compromise_on_artifact_producer" in s.rules_fired for s in items):
            flags.append("Embedded malicious code (CWE-506) on a host that produces artifacts: treat as a "
                         "compromise. Patching is not enough; rebuild the host and review what it built "
                         "since the first detection.")
        if any("cvss_unknown_assumed_high" in s.rules_fired for s in items):
            flags.append("CVSS missing; impact assumed high.")

        prod_key = product if product and not str(product).startswith("qid:") else None
        cve_facts = []
        for s in sorted(items, key=lambda s: -s.score):
            i = intel[s.finding.cve]
            ranges = [_describe(r) for r in i.affected if prod_key and r.cpe_product == prod_key][:12]
            cve_facts.append({
                "cve": i.cve, "cvss": i.cvss, "epss": i.epss, "epss_percentile": i.epss_percentile,
                "kev": i.kev, "kev_ransomware": i.kev_ransomware, "kev_date_added": i.kev_date_added,
                "fixed_in": s.applicability.fixed_in, "applicability": s.applicability.reason,
                "vulnerable_versions": [x for x in ranges if x],
                "score": s.score, "priority": s.priority, "score_breakdown": s.breakdown,
                "rules_fired": s.rules_fired, "scanner_detection": s.finding.detection_type,
                "scanner_title": s.finding.qid_title,
            })
        facts = {
            "kind": kind,
            "host": host,
            "ip": items[0].finding.ip,
            "environment": asset.environment if asset else "unknown (not in CMDB)",
            "business_criticality": asset.criticality if asset else None,
            "internet_facing": asset.internet_facing if asset else None,
            "produces_artifacts": asset.produces_artifacts if asset else None,
            "owner_group": asset.owner_group if asset else "Unassigned",
            "product": product if product and not str(product).startswith("qid:") else None,
            "product_name": next((sw.name for sw in (asset.software if asset else [])
                                  if sw.cpe_product == product), None),
            "installed_version": installed,
            "target_version": target,
            "target_version_note": target_note,
            "priority": priority,
            "sla_days": sla,
            "due_date": (today + timedelta(days=sla)).isoformat() if sla else None,
            "cves": cve_facts,
        }
        untrusted = []
        for s in items:
            if s.finding.scanner_results and s.finding.scanner_results not in untrusted:
                untrusted.append(s.finding.scanner_results)
        for c in cves:
            d = intel[c].description
            if d:
                untrusted.append(f"{c}: {d[:400]}")

        tasks.append(PatchTask(
            task_id="", kind=kind, host=host, product=facts["product"], installed_version=installed,
            target_version=target, cves=cves, priority=priority, sla_days=sla,
            score=max(s.score for s in items), finding_ids=[s.finding.finding_id for s in items],
            facts=facts, untrusted_text=untrusted, analyst_flags=flags,
        ))

    tasks.sort(key=lambda t: (_KIND_ORDER[t.kind], _ORDER[t.priority], -t.score, t.host))
    for n, t in enumerate(tasks, 1):
        t.task_id = f"T{n:02d}"
    return tasks
