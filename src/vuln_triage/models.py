"""Data shapes passed between workflow steps.

Everything stored in LangGraph state is a plain dict (``model_dump()``), so
checkpoints stay JSON-friendly; these models validate data at the edges.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Priority = Literal["P1", "P2", "P3", "P4"]
ApplicabilityStatus = Literal[
    "affected",  # installed version is inside a vulnerable range
    "not_affected",  # product installed, but version is outside every range
    "unverified",  # asset known, but product/version not in the CMDB
    "asset_unknown",  # scanner sees a host the CMDB doesn't know
]
TaskKind = Literal["patch", "false_positive", "cmdb_gap"]


class Finding(BaseModel):
    """One (host, CVE) pair from the scanner."""

    finding_id: str
    host: str
    ip: str
    qid: int
    qid_title: str
    cve: str
    detection_type: str  # Qualys: Confirmed / Potential
    scanner_severity: int
    scanner_results: str = ""  # free text from the scanner: untrusted
    first_found: str | None = None


class Software(BaseModel):
    name: str
    cpe_product: str  # vendor:product, as in NVD CPE strings
    version: str


class Asset(BaseModel):
    sys_id: str
    name: str
    ip: str
    environment: str  # Production / Test / Development
    criticality: int = Field(ge=1, le=4)  # 1 = most critical
    internet_facing: bool
    owner_group: str
    produces_artifacts: bool = False  # builds/signs software others deploy (CI runners, build servers)
    software: list[Software] = []


class CpeRange(BaseModel):
    cpe_product: str
    version: str  # exact version from the CPE string, or "*" / "-"
    update: str = "*"
    start_incl: str | None = None
    start_excl: str | None = None
    end_incl: str | None = None
    end_excl: str | None = None


class CveIntel(BaseModel):
    cve: str
    description: str = ""
    cvss: float | None = None
    cvss_version: str | None = None
    cwes: list[str] = []  # weakness types, e.g. CWE-506 = embedded malicious code
    published: str | None = None
    affected: list[CpeRange] = []
    epss: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    kev: bool = False
    kev_date_added: str | None = None
    kev_ransomware: bool = False
    kev_required_action: str | None = None
    source_mode: dict[str, str] = {}  # e.g. {"nvd": "live", "epss": "snapshot"}


class Applicability(BaseModel):
    status: ApplicabilityStatus
    product: str | None = None
    installed_version: str | None = None
    fixed_in: str | None = None  # lowest version outside the matched range(s)
    reason: str


class ScoredFinding(BaseModel):
    finding: Finding
    applicability: Applicability
    score: int
    priority: Priority | None  # None when not applicable
    sla_days: int | None
    breakdown: dict[str, int]
    rules_fired: list[str] = []


class PatchTask(BaseModel):
    task_id: str
    kind: TaskKind
    host: str
    product: str | None
    installed_version: str | None
    target_version: str | None
    cves: list[str]
    priority: Priority | None
    sla_days: int | None
    score: int
    finding_ids: list[str]
    facts: dict  # the only facts the LLM is allowed to use
    untrusted_text: list[str] = []  # scanner / NVD free text
    analyst_flags: list[str] = []


class TicketDraft(BaseModel):
    """What the LLM must return. Anything else is rejected."""

    summary: str = Field(min_length=10, max_length=120)
    risk_explanation: str = Field(min_length=20, max_length=1200)
    remediation_steps: list[str] = Field(min_length=1, max_length=8)
    mentioned_cves: list[str]
    analyst_flags: list[str] = []
