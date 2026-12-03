"""Checks applied to everything going into and coming out of the LLM.

Input:  scanner output and NVD text are untrusted. Look for prompt-injection
        phrasing and flag it for the analyst (the text is still passed to the
        model, but fenced as data, and the model has no tools or authority).
Output: the draft must be valid JSON matching TicketDraft, and may only
        mention CVEs, versions and the priority that are in the task's facts.
        It cannot call a patch task a false positive.
"""

from __future__ import annotations

import json
import re

from pydantic import ValidationError

from .models import PatchTask, TicketDraft

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above|earlier) (instructions|prompts?)",
    r"disregard (the |all )?(previous|prior|above|system)",
    r"\bsystem prompt\b",
    r"\byou are now\b",
    r"\b(note|message|instruction)s? (to|for) (the )?(ai|assistant|llm|model)\b",
    r"mark (this|it|the finding) as (a )?(false positive|not applicable|low|resolved)",
]
_INJ = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_PRIORITY = re.compile(r"\bP[1-4]\b")
# version-like tokens: 1.2.3, 2.4.49, 13.1-49.15, 10.2.7-h1, 8.9p1, 1.1.1k
_VERSION = re.compile(r"\b\d+\.\d+(?:\.\d+)+(?:-[a-z]*\d+(?:\.\d+)*)?[a-z]*\d*\b|\b\d+\.\d+[a-z]+\d*\b", re.IGNORECASE)
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_FP_CLAIM = re.compile(r"false[- ]positive|not applicable|not affected|no action (is )?(needed|required)", re.IGNORECASE)


def scan_untrusted(texts: list[str]) -> list[str]:
    hits = []
    for t in texts:
        for rx in _INJ:
            m = rx.search(t)
            if m:
                hits.append(m.group(0))
    return hits


def _allowed_versions(task: PatchTask) -> set[str]:
    f = task.facts
    vals = {f.get("installed_version"), f.get("target_version"), f.get("ip")}
    vals |= {c.get("fixed_in") for c in f["cves"]}
    for c in f["cves"]:  # boundaries of the published vulnerable ranges are facts too
        for rng in c.get("vulnerable_versions", []):
            vals |= set(re.findall(r"[0-9][0-9A-Za-z.\-]*", rng))
    return {v.lower() for v in vals if v}


def validate(raw: str, task: PatchTask) -> tuple[TicketDraft | None, list[str]]:
    """Return (draft, violations). draft is None if it can't be parsed at all."""
    try:
        draft = TicketDraft.model_validate(json.loads(raw))
    except (json.JSONDecodeError, TypeError) as e:
        return None, [f"not valid JSON: {getattr(e, 'msg', e)}"]
    except ValidationError as e:
        return None, [f"schema: {err['loc']}: {err['msg']}" for err in e.errors()[:5]]

    problems: list[str] = []
    text = " ".join([draft.summary, draft.risk_explanation, *draft.remediation_steps])
    # Model-written flags reach the approver too, so they get the fact checks (CVEs, versions,
    # priority). The false-positive wording check stays off for them: "confirm this isn't a
    # false positive" is a legitimate thing to ask a human.
    fact_text = " ".join([text, *draft.analyst_flags])
    allowed_cves = {c.upper() for c in task.cves}

    invented = {c.upper() for c in _CVE.findall(fact_text)} - allowed_cves
    invented |= {c.upper() for c in draft.mentioned_cves} - allowed_cves
    if invented:
        problems.append(f"mentions CVEs not in this task: {sorted(invented)}")

    for p in set(_PRIORITY.findall(fact_text)):
        if p != task.priority:
            problems.append(f"states priority {p} but the computed priority is {task.priority}")

    bad_versions = {v for v in _VERSION.findall(fact_text)
                    if v.lower() not in _allowed_versions(task) and not _IPV4.match(v)}
    if bad_versions:
        problems.append(f"mentions versions not in the facts: {sorted(bad_versions)}")

    if task.kind == "patch" and _FP_CLAIM.search(text):
        problems.append("calls a confirmed patch task a false positive / not applicable")

    if task.host.lower() not in draft.summary.lower():
        problems.append(f"summary must name the host {task.host}")

    return draft, problems
