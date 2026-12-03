"""Deterministic, explainable priority scoring.

The LLM never decides priority. Points come from three questions:
  1. Threat   - is it being exploited (KEV) or likely to be (EPSS)?
  2. Impact   - how bad is it if exploited (CVSS)?
  3. Exposure - how important is the asset, and can the internet reach it?
Every point awarded is kept in ``breakdown`` so a reviewer can see why.
Change POLICY to tune it; tests and eval show the effect.
"""

from __future__ import annotations

from .models import Applicability, Asset, CveIntel, Finding, ScoredFinding

POLICY = {
    "kev": 50,
    "kev_ransomware": 10,
    "epss": [(0.5, 30), (0.1, 20), (0.01, 10)],  # (minimum probability, points)
    "cvss": [(9.0, 20), (7.0, 15), (4.0, 8), (0.0, 3)],
    "cvss_unknown": 15,  # assume high when NVD has no score yet
    "criticality": {1: 20, 2: 14, 3: 8, 4: 3},
    "criticality_unknown": 14,  # host missing from CMDB: assume "somewhat critical"
    "internet_facing": 15,
    "tiers": [(85, "P1"), (65, "P2"), (45, "P3"), (0, "P4")],
    "sla_days": {"P1": 7, "P2": 14, "P3": 30, "P4": 90},
    # A planted backdoor is a compromise, not a bug. On a host whose output other systems run,
    # it spreads to everything built there, which CVSS/EPSS/KEV don't capture.
    "malicious_code_cwes": {"CWE-506"},
}


def _tier(points: int) -> str:
    return next(p for threshold, p in POLICY["tiers"] if points >= threshold)


def score(finding: Finding, appl: Applicability, intel: CveIntel, asset: Asset | None) -> ScoredFinding:
    if appl.status == "not_affected":
        return ScoredFinding(finding=finding, applicability=appl, score=0, priority=None, sla_days=None,
                             breakdown={}, rules_fired=["not_applicable"])

    b: dict[str, int] = {}
    rules: list[str] = []

    # 1. threat
    if intel.kev:
        b["kev"] = POLICY["kev"]
        if intel.kev_ransomware:
            b["kev_ransomware"] = POLICY["kev_ransomware"]
    elif intel.epss is not None:
        b["epss"] = next((pts for floor, pts in POLICY["epss"] if intel.epss >= floor), 0)
    else:
        b["epss"] = 0
        rules.append("no_epss_data")

    # 2. impact
    if intel.cvss is None:
        b["cvss"] = POLICY["cvss_unknown"]
        rules.append("cvss_unknown_assumed_high")
    else:
        b["cvss"] = next(pts for floor, pts in POLICY["cvss"] if intel.cvss >= floor)

    # 3. exposure
    if asset is None:
        b["criticality"] = POLICY["criticality_unknown"]
        rules.append("asset_not_in_cmdb")
    else:
        b["criticality"] = POLICY["criticality"][asset.criticality]
        if asset.internet_facing:
            b["internet_facing"] = POLICY["internet_facing"]

    total = sum(b.values())
    priority = _tier(total)

    if set(intel.cwes) & POLICY["malicious_code_cwes"]:
        rules.append("embedded_malicious_code")
        if asset is not None and asset.produces_artifacts and priority != "P1":
            priority = "P1"
            rules.append("override_compromise_on_artifact_producer")

    # Hard rule: a known-exploited flaw on an internet-facing asset is always P1.
    if intel.kev and asset is not None and asset.internet_facing and priority != "P1":
        priority = "P1"
        rules.append("override_kev_internet_facing")

    return ScoredFinding(finding=finding, applicability=appl, score=total, priority=priority,
                         sla_days=POLICY["sla_days"][priority], breakdown=b, rules_fired=rules)
