"""Deterministic ticket drafter: no model, same JSON contract.

Used when no API key is set, in tests, and as the fallback when an LLM draft
fails the guardrails twice. It only restates facts, so it always passes.
"""

from __future__ import annotations

import json


def draft_from_facts(f: dict) -> dict:
    host, kind = f["host"], f["kind"]
    cves = [c["cve"] for c in f["cves"]]
    top = f["cves"][0]
    product = f.get("product_name") or (f.get("product") or "affected software").split(":")[-1].replace("_", " ")

    if kind == "false_positive":
        summary = f"Close scanner false positive for {product} on {host} ({len(cves)} CVE(s))"
        risk = (f"The scanner flagged {', '.join(cves)} on {host}, but the CMDB records {product} "
                f"{f.get('installed_version')}, which is outside the vulnerable ranges published in NVD. "
                f"Detection type: {top['scanner_detection']}.")
        steps = [
            f"Confirm on {host} that the running {product} version is {f.get('installed_version')}.",
            "If confirmed, mark the detection as a false positive / exception in the scanner.",
            "If the running version differs, reopen and update the CMDB record.",
        ]
    elif kind == "cmdb_gap":
        summary = f"Register {host} in the CMDB and verify {len(cves)} open finding(s)"
        risk = (f"{host} ({f['ip']}) was scanned but is not in the CMDB, so its owner, criticality and "
                f"installed versions are unknown. It was scored as if it were somewhat critical. "
                f"Highest-risk finding: {top['cve']} (CVSS {top['cvss']}, EPSS {top['epss']}).")
        steps = [
            f"Identify the owner of {host} and add it to the CMDB with criticality and exposure.",
            f"Verify the installed version for {', '.join(cves)}.",
            "Re-run triage so the findings are scored with real asset data.",
        ]
    else:
        kev = [c["cve"] for c in f["cves"] if c["kev"]]
        threat = (f"{', '.join(kev)} {'is' if len(kev) == 1 else 'are'} on the CISA Known Exploited Vulnerabilities list"
                  if kev else f"the highest exploitation likelihood is EPSS {max((c['epss'] or 0) for c in f['cves']):.3f}")
        exposure = "internet-facing" if f.get("internet_facing") else "internal"
        summary = f"Patch {product} on {host} ({len(cves)} CVE(s))"
        article = "an" if exposure[0] in "aeiou" else "a"
        risk = (f"{host} is {article} {exposure} {f['environment']} asset with business criticality "
                f"{f.get('business_criticality')}. {threat}. Highest CVSS in this group is "
                f"{max((c['cvss'] or 0) for c in f['cves'])}.")
        target = f.get("target_version")
        steps = [f"Upgrade {product} on {host} from {f.get('installed_version')} to {target} or later."
                 if target else f"Upgrade {product} on {host} to the fixed version named in the vendor advisory."]
        if kev:
            steps.append("Check logs on the host for signs of exploitation before and after patching.")
        steps.append("Re-scan the host to confirm the findings are closed.")
    return {"summary": summary[:120], "risk_explanation": risk, "remediation_steps": steps,
            "mentioned_cves": cves, "analyst_flags": []}


class TemplateDrafter:
    name = "template"

    def complete(self, system: str, user: str) -> tuple[str, dict]:
        # the user message may have retry feedback appended after the JSON
        facts = json.JSONDecoder().raw_decode(user)[0]["task_facts"]
        return json.dumps(draft_from_facts(facts)), {"prompt_tokens": 0, "completion_tokens": 0, "model": "template"}
