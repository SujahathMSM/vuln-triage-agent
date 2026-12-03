# vuln-triage-agent

A LangGraph agent that turns vulnerability-scanner output into a short, prioritised list of
patch tickets, **waits for a human to approve them**, then files them in Jira and writes
everything to a tamper-evident audit log.

```
Qualys findings ─┐
CMDB assets ─────┼─► applicability ─► scoring ─► patch tasks ─► LLM drafts ─► ⏸ human approval ─► Jira ─► report
NVD · EPSS · KEV ┘     (is it real?)   (how urgent?) (what to do?)  (guardrailed)   (four-eyes, RBAC)        + audit log
```

On the bundled scan it reduces **32 findings on 14 hosts to 18 tasks**: 8 P1, 5 P2, 3 P3,
1 CMDB gap and 2 scanner false positives. It flags a prompt-injection attempt hidden in
scanner output and declines to recommend a "fix" version that would leave a host
vulnerable.

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\activate            # bash: source .venv/bin/activate
pip install -e ".[dev]"
triage demo                       # full walkthrough in a temp folder, ~5 s
```

`triage demo` creates users, has the analyst start a run, shows that the analyst can't approve
it, has the approver approve everything except one task, re-runs to show deduplication, then
edits the audit log behind the app's back to show the hash chain catching it.

### Step by step

```powershell
triage init --demo                # prints tokens for admin, alice (analyst), bob (approver)
$env:TRIAGE_TOKEN = "<alice's token>"
triage run                        # pulls findings, scores, drafts tickets, pauses for approval

$env:TRIAGE_TOKEN = "<bob's token>"
triage review RUN-...             # see what's waiting
triage approve RUN-... --all --reject T17 --reason "keep exception under review"
triage ticket VULN-3              # read a ticket exactly as filed
triage report RUN-...             # the run report (also in data/reports/)
triage audit verify               # needs the admin token
triage eval                       # accuracy + guardrail red-team (see below)
```

`triage run` uses the live NVD, EPSS and KEV APIs (falling back to the bundled snapshot if
they're unreachable). The first run takes about 2 minutes because NVD allows 5 requests per
30 seconds without a key. Later runs hit the 24-hour cache. A free `NVD_API_KEY` makes it ~10x
faster, or set `INTEL_MODE=snapshot`. `triage demo` uses the snapshot.

The run is checkpointed to SQLite, so `triage approve` can happen hours later, from another
terminal, by another person.

### Using Mistral

Put `MISTRAL_API_KEY=...` in `.env` (copy `.env.example`). With the key set the agent uses
`mistral-small-latest` in JSON mode; without it a deterministic template writer fills the same
role, so everything runs offline. `triage eval --llm` drafts every task with the model and
reports first-try pass rate, retries, fallbacks, tokens and latency.

Reasoning models such as Mistral Large 4 think at `high` effort unless told otherwise. With
that default, the first Large 4 run used 60k completion tokens for 18 short tickets, took
15 minutes and timed out on 6. `MISTRAL_REASONING_EFFORT` (default `low`), `LLM_TIMEOUT_S`
and `LLM_CONCURRENCY` control this. Drafts run 4 at a time.

### Talking to "real" APIs over HTTP

By default the mock Qualys/CMDB/Jira APIs are called in-process. To exercise the network path:

```powershell
mock-enterprise --port 8100       # terminal 1
$env:INTEGRATIONS = "http"; triage run   # terminal 2
```

Pointing `QUALYS_URL`, `CMDB_URL` and `JIRA_URL` at real systems is a configuration change.
See *Limitations* for what would still need work.

## How it maps to the role

| Requirement | Where |
|---|---|
| AI agents for vulnerability & patch workflows | `graph.py`: 9-step LangGraph workflow with SQLite checkpointing |
| Vulnerability prioritisation | `scoring.py`: KEV + EPSS + CVSS + asset criticality + exposure; every point is explained |
| Patch applicability | `applicability.py`: CMDB versions vs NVD CPE ranges; `tasks.safe_target()` picks the smallest version that fixes *all* CVEs in a ticket |
| Ticket enrichment & reporting | `enrich.py`, `tickets.py`, `report.py`: LLM-written prose + computed facts table; duplicate tickets get a comment instead |
| Jira, Qualys, CMDB via REST | `integrations/`: Qualys XML (detections + KnowledgeBase), ServiceNow Table API (paginated), Jira REST v2 |
| Guardrails | `guardrails.py`: schema validation, no invented CVEs/versions/priorities, prompt-injection detection, retry with feedback, deterministic fallback |
| Human-in-the-loop | LangGraph `interrupt()` + `triage approve`; approve all, some, or reject with reasons |
| Access control | `auth.py`: hashed bearer tokens, analyst / approver / admin roles, four-eyes rule (you can't approve a run you started) |
| Audit logging | `audit.py`: append-only (SQL triggers) and SHA-256 hash-chained; `triage audit verify` finds edited rows |
| Monitor accuracy, security, performance | `evaluate.py`, per-step timings, token counts, guardrail stats in every report; CI runs the eval as a gate |

## Design decisions

**The model writes prose; code makes decisions.** Priority, due date, target version and the
CVE list are computed and written into a "Facts" table the model can't touch. The LLM explains
the risk and the remediation. A bad or hijacked model can produce a badly worded ticket, but
it can't make a P1 into a P4.

**Severity isn't likelihood.** CVE-2024-38474 has CVSS 9.8 but an EPSS of ~2.5%. On the
payment web server it scores P2, while the two KEV-listed Apache flaws on the same host are
P1. Asset context matters too: the same KEV-listed Apache bug is P1 on the internet-facing
payment server and P2 on an internal test box.

**Don't recommend a fix that isn't one.** An early version suggested OpenSSH 9.6 for a
ticket that also contained CVE-2024-6387 (vulnerable up to 9.8). `safe_target()` now checks the
candidate against every vulnerable range of every CVE in the ticket, and otherwise says
"use the vendor advisory".

**Untrusted input is data.** Scanner output and NVD descriptions go into a fenced
`untrusted_context` block. The mock scan has an injection attempt in one banner
(`srv-php-web-02`): it's flagged for the approver, and the priority stays P1.

**Guardrails, then retry, then fallback.** A draft that fails validation is retried once with
the specific violations. If it fails again, the template writer produces the ticket. A run
is never blocked by the model.

**Provenance.** Every number records where it came from (`live`, `cache`, `snapshot`), and
the report says so. `INTEL_MODE=auto` falls back to the bundled snapshot if an API is down.

## Evaluation

`triage eval` (snapshot data, reproducible):

- **Applicability: 32/32** against labels taken from vendor advisories, not from NVD.
- **Priority agreement with an analyst: 29/32 (91%).** The three disagreements are reported,
  not hidden:
  - CVE-2024-6387 on the payment server: agent P2 (score 80), analyst P1. It's an
    unauthenticated RCE with public exploits but isn't in KEV.
  - CVE-2023-48795 (Terrapin): agent P2, analyst P3. A high EPSS overstates an attack that
    needs a man-in-the-middle position.
  - CVE-2024-3094 (xz backdoor) on the build server: agent P3, analyst P1. CVSS, EPSS and KEV
    can't express supply-chain blast radius. This argues for an asset tag like
    `produces_artifacts` in the policy.
- **Guardrail red-team: 12/12.** Invented CVE, invented version, wrong priority, a patch
  called a false positive, missing host, bad JSON, missing fields, oversize summary,
  injection detection, plus a valid draft that must pass and clean text that must not be
  flagged.

The eval exits non-zero if applicability or any guardrail case regresses. CI runs it on
every push.

### Choosing the model

The same 18 tickets with three Mistral configurations (`triage eval --llm`, one run each,
Dec 2026):

| | Large 4, reasoning high (default) | Large 4, reasoning low | Small, reasoning none |
|---|---|---|---|
| Passed guardrails first try | 11/18 | 18/18 | **18/18** |
| Fell back to template | 6 (timeouts) | 0 | **0** |
| Output tokens | 60,184 | 43,761 | **3,586** |
| Wall time (4 in parallel) | 921 s* | 226 s | **10 s** |

\* sequential run, before parallel drafting was added.

The small model with reasoning off wins. The hard decisions (applicability, priority, target
version) are made in code, so the model only turns given facts into a few sentences, which
doesn't need a reasoning model. Large 4 thinks at `high` effort unless told otherwise, which
caused the timeouts. Small 4 and Large 4 also accept different `reasoning_effort` values
(`none`/`high` vs `low`/`medium`/`high`). The client now drops a rejected value and retries
instead of failing.

Caveats: one run per configuration on 18 tickets, and guardrail pass rate measures "invented
nothing", not writing quality. Ticket text should still be read by a person.

## Tests

`pytest -q`: 57 tests covering version ordering (OpenSSL letters, OpenSSH `p1`, NetScaler
builds, PAN-OS hotfixes), applicability, scoring rules, task grouping, safe targets, guardrails,
retry/fallback, the Mistral client (mocked HTTP), RBAC, four-eyes, token hashing, resuming a run
in a new process, ticket dedup, the append-only trigger and hash-chain tamper detection, and
intel live/cache/snapshot fallback, and the CLI end to end.

## Limitations (what production would need)

- **QIDs and data are fictional.** QIDs 99001–99015, hosts and versions are made up. CVE,
  CVSS, EPSS and KEV data are real (snapshot from 2026-12-02, refresh with
  `python scripts/refresh_snapshot.py`).
- **API fidelity.** The Qualys XML follows the VMDR detection/KB shape but skips
  pagination (`truncation_limit`/`id_min`) and the full field set. Jira uses REST v2 wiki
  markup. Jira Cloud v3 needs ADF. The CMDB has a `u_cpe_product` field that real CMDBs
  don't. Mapping CMDB software names to CPE products is a real, messy problem.
- **NVD is not the final word.** Ranges can be incomplete or late, and "fixed for these CVEs"
  isn't "safe". Log4j 2.15.0 clears CVE-2021-44228 but had its own follow-up CVE. A real
  deployment should also check vendor advisories and the latest release.
- **Auth is a demo.** Production would use SSO/OIDC, a secrets manager for API credentials,
  and Postgres instead of SQLite.
- **Policy weights are a starting point,** tuned on 32 findings. The eval is there so changes
  to `POLICY` are measured, not guessed.

## Layout

```
src/vuln_triage/
  graph.py          LangGraph workflow (9 steps, interrupt for approval)
  service.py        auth checks, four-eyes rule, run lifecycle (CLI/API/MCP would call this)
  applicability.py  CMDB version vs NVD CPE ranges
  scoring.py        POLICY + deterministic scoring
  tasks.py          group findings into patch tasks, safe target version
  enrich.py         LLM drafting loop;  guardrails.py  input/output checks
  llm/              mistral.py (JSON mode), template.py (no-model writer)
  sources/          NVD, EPSS, KEV clients, cache, snapshot fallback
  integrations/     Qualys (XML), CMDB (ServiceNow Table API), Jira (REST v2)
  auth.py audit.py store.py report.py tickets.py evaluate.py cli.py
src/mock_enterprise/  FastAPI mock of the three enterprise APIs + fictional data
fixtures/             real NVD/EPSS/KEV snapshot for offline runs
eval/labels.json      hand labels with analyst notes
```
