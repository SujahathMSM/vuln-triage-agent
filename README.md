<p align="center">
  <img src="docs/hero.png" alt="vuln-triage-agent: scanner findings, CMDB context and threat intel flow through a deterministic triage engine, guardrailed LLM drafts and human approval into Jira tickets, an audit log and a run report" width="100%">
</p>

<p align="center">
  <a href="https://github.com/SujahathMSM/vuln-triage-agent/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SujahathMSM/vuln-triage-agent/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="LangGraph" src="https://img.shields.io/badge/agent-LangGraph-1C3C3C">
  <img alt="Mistral" src="https://img.shields.io/badge/LLM-Mistral-FA520F">
  <img alt="Tests" src="https://img.shields.io/badge/tests-67%20passing-2ea44f">
  <img alt="Eval gate" src="https://img.shields.io/badge/eval%20gate-applicability%2032%2F32%20%C2%B7%20guardrails%2012%2F12-8b5cf6">
  <img alt="Live-tested" src="https://img.shields.io/badge/live--tested-Jira%20Cloud%20%C2%B7%20ServiceNow-0052CC">
</p>

<p align="center">
  <a href="#demo">Demo</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#live-test-against-jira-cloud-and-servicenow">Live test</a> ·
  <a href="#evaluation">Evaluation</a> ·
  <a href="#limitations">Limitations</a>
</p>

A LangGraph agent that turns vulnerability-scanner output into a short, prioritised list of
patch tickets, **waits for a human to approve them**, then files them in Jira and writes every
step to a tamper-evident audit log.

On the bundled scan it reduces **32 findings on 14 hosts to 18 tasks**: 9 P1, 5 P2 and 2 P3 (one
of them a host missing from the CMDB), plus 2 scanner false positives.

## Demo

<p align="center">
  <img src="docs/demo.gif" alt="Animated walkthrough: gather findings, run triage, approval with RBAC and four-eyes, tickets filed in Jira, re-run adds comments instead of duplicates, audit tamper check, results" width="100%">
</p>

<sub>A 35-second walkthrough recreated from a real run: live Jira Cloud and ServiceNow, Qualys
data from the local mock. Hosts and users are demo data. Full quality:
[`docs/demo.mp4`](docs/demo.mp4).</sub>

## Highlights

- **Code decides, the model writes.** Priority, due date, target version and the CVE list are
  computed. Mistral only writes the explanation, inside guardrails, so a bad or hijacked model
  can't turn a P1 into a P4.
- **Patch applicability, not just CVE matching.** Installed versions from the CMDB are checked
  against NVD's vulnerable ranges. This catches scanner false positives, and the agent refuses
  to suggest a "fix" version that leaves any CVE in the ticket open.
- **Real risk signals.** CISA KEV, EPSS, CVSS, asset criticality and internet exposure, with
  every point shown on the ticket. A backdoor (CWE-506) on a build server is treated as a
  compromise.
- **Human in the loop, enforced.** The run pauses with a LangGraph `interrupt()` and resumes
  from a SQLite checkpoint. Roles are enforced, and nobody can approve a run they started.
- **Evidence by default.** An append-only, hash-chained audit log, a run report with timings,
  tokens and guardrail stats, and an eval gate in CI.
- **Tested against real systems.** Jira Cloud and ServiceNow, which surfaced five differences
  the mocks had missed ([details](#live-test-against-jira-cloud-and-servicenow)).

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\activate            # bash: source .venv/bin/activate
pip install -e ".[dev]"
triage demo                       # full offline walkthrough in a temp folder, a few seconds
```

`triage demo` creates users, has the analyst start a run, shows that the analyst can't approve
it, has the approver approve everything except one task, re-runs to show deduplication, then
edits the audit log behind the app's back to show the hash chain catching it.

<details>
<summary><b>Step by step</b></summary>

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
triage eval                       # accuracy + guardrail red-team
```

`triage run` uses the live NVD, EPSS and KEV APIs, falling back to the bundled snapshot if
they're unreachable. Without an `NVD_API_KEY` the first run takes about 2 minutes (NVD allows 5
requests per 30 seconds); later runs use a 24-hour cache. A free key makes it about 10x faster,
or set `INTEL_MODE=snapshot`. The run is checkpointed, so `triage approve` can happen hours
later, from another terminal, by another person.
</details>

<details>
<summary><b>Using Mistral</b></summary>

Put `MISTRAL_API_KEY=...` in `.env` (copy `.env.example`). With a key the agent uses Mistral in
JSON mode. Without one, a deterministic template writer fills the same role, so everything runs
offline. `triage eval --llm` drafts every task with the model and reports first-try pass rate,
retries, fallbacks, tokens and latency.

Reasoning models such as Mistral Large 4 think at `high` effort unless told otherwise.
`MISTRAL_REASONING_EFFORT`, `LLM_TIMEOUT_S` and `LLM_CONCURRENCY` control this; drafts run
4 at a time. See [Choosing the model](#choosing-the-model).
</details>

## How it works

```mermaid
flowchart LR
  A[fetch_findings<br/><sub>Qualys API</sub>] --> B[load_assets<br/><sub>ServiceNow CMDB</sub>]
  B --> C[gather_intel<br/><sub>NVD · EPSS · KEV</sub>]
  C --> D[assess_and_score<br/><sub>applicability + policy</sub>]
  D --> E[build_tasks<br/><sub>group · safe target</sub>]
  E --> F[draft_tickets<br/><sub>Mistral + guardrails</sub>]
  F --> G{{approval<br/><sub>interrupt · RBAC · four-eyes</sub>}}
  G --> H[create_tickets<br/><sub>Jira · dedup</sub>]
  H --> I[write_report]
```

Every step writes to the audit log, and the state is checkpointed after each one.

| Capability | Where |
|---|---|
| Agentic workflow | `graph.py`: 9-step LangGraph workflow with SQLite checkpointing |
| Prioritisation | `scoring.py`: KEV + EPSS + CVSS + asset criticality + exposure; every point is explained |
| Patch applicability | `applicability.py`: CMDB versions vs NVD CPE ranges; `tasks.safe_target()` picks the smallest version that fixes *all* CVEs in a ticket |
| Ticket enrichment & reporting | `enrich.py`, `tickets.py`, `report.py`: LLM-written prose + computed facts table; duplicate tickets get a comment instead |
| Enterprise integrations | `integrations/`: Qualys (XML: detections + KnowledgeBase), ServiceNow Table API, Jira REST. **Jira and ServiceNow tested live**; Qualys against a mock |
| Guardrails | `guardrails.py`: schema validation, no invented CVEs/versions/priorities, prompt-injection detection, retry with feedback, deterministic fallback |
| Human-in-the-loop | LangGraph `interrupt()` + `triage approve`; approve all, some, or reject with reasons |
| Access control | `auth.py`: hashed bearer tokens, analyst / approver / admin roles, four-eyes rule |
| Audit logging | `audit.py`: append-only (SQL triggers) and SHA-256 hash-chained; `triage audit verify` finds edited rows |
| Monitoring | `evaluate.py`, per-step timings, token counts and guardrail stats in every report; CI runs the eval as a gate |

### Design decisions

**The model writes prose; code makes decisions.** Priority, due date, target version and the
CVE list go into a "Facts" table the model can't touch. The LLM explains the risk and the
remediation. A bad model can produce a badly worded ticket, but not a wrong priority.

**Severity isn't likelihood.** CVE-2024-38474 has CVSS 9.8 but an EPSS of about 2.5%. On the
payment web server it scores P2, while the two KEV-listed Apache flaws on the same host are P1.
The same KEV-listed bug is P1 on the internet-facing payment server and P2 on an internal test
box.

**Don't recommend a fix that isn't one.** An early version suggested OpenSSH 9.6 for a ticket
that also contained CVE-2024-6387 (vulnerable up to 9.8). `safe_target()` now checks every
candidate against every vulnerable range of every CVE in the ticket, and otherwise says "use
the vendor advisory".

**Untrusted input is data.** Scanner output and NVD descriptions go into a fenced
`untrusted_context` block. One scan banner contains an injection attempt: it's flagged for the
approver, and the priority stays P1.

**Guardrails, then retry, then fallback.** A draft that fails validation is retried once with
the specific violations, then replaced by the template writer. A run is never blocked by the
model.

**Provenance.** Every number records where it came from (`live`, `cache` or `snapshot`), and
the report says so.

## Live test against Jira Cloud and ServiceNow

Run on 2026-12-03 against a ServiceNow developer instance (Australia release) and a Jira Cloud
site, with Qualys on the local mock. **All 7 checks passed.** Evidence:
[`eval/results/live-check-2026-12-03.md`](eval/results/live-check-2026-12-03.md).

| | |
|---|---|
| ServiceNow | 53 servers read (40 demo servers that ship with the instance + 13 seeded), 17 software installs, custom `u_produces_artifacts` read correctly |
| Policy | xz backdoor on the build server came out P1, using the CMDB tag and the NVD weakness type |
| Jira | 18/18 tickets created with priority, labels and due date. A second run added 18 comments and created 0 duplicates |
| Writer / intel | `mistral-small-latest` (reasoning off); live NVD, EPSS and KEV |
| Audit | hash chain intact (95 entries) |
| Not tested live | Qualys: no account. The client follows the VMDR API format and was tested against the mock only |

**What the real systems caught that the mocks didn't:**

- **Jira had removed the search endpoint the client used.** `/rest/api/2/search` returns 410
  on Jira Cloud. The client now uses `/search/jql`, and the mock returns 410 for the old path so
  the client can't regress to it.
- **ServiceNow returns fields as `{value, display_value}` objects**, and reference fields as
  sys_ids. The mock returned plain strings. The client now handles both.
- **The instance had no Software Installation table** (`cmdb_sam_sw_install` needs the SAM
  plugin). The client and seed script now detect this and fall back to the base CMDB model
  (`cmdb_ci_spkg` + `cmdb_software_instance`).
- **New ServiceNow instances block basic-auth API calls** (401 with a correct password) until
  the account is granted API access.
- **Exposure uses ServiceNow's built-in `internet_facing` field** instead of a custom column.

<details>
<summary><b>Reproduce it: set up Jira Cloud and ServiceNow</b></summary>

Each system is configured separately, so any mix of real and mock works. Jira Cloud and
ServiceNow both offer free instances. Qualys needs a subscription or trial; without one, leave
`QUALYS_URL` on the local mock.

**Jira Cloud** (free plan)
1. Create a site, then a project with key `VULN` (or set `JIRA_PROJECT`). If the project doesn't
   allow priority or due date when creating issues, the client creates the ticket without them
   and records that.
2. Create an API token at id.atlassian.com → Security → API tokens.
3. In `.env`: `JIRA_URL=https://<site>.atlassian.net`, `JIRA_USER=<your email>`,
   `JIRA_PASS=<API token>`.

**ServiceNow** (free developer instance from developer.servicenow.com)
1. Add three columns (System Definition → Tables). Exposure uses the built-in `internet_facing`
   field; these stand in for data a real CMDB would hold in some form:
   - on **Server [cmdb_ci_server]**: `u_business_criticality` (String), `u_produces_artifacts`
     (True/False)
   - `u_cpe_product` (String) on the software table: **Software Installation
     [cmdb_sam_sw_install]** if the SAM plugin is installed, otherwise **Software
     [cmdb_ci_spkg]**. The seed script and the agent detect which one exists.
2. In `.env`: `CMDB_URL=https://<instance>.service-now.com`, `CMDB_USER=admin`,
   `CMDB_PASS=<instance password>`. New instances block password (basic auth) API access and
   return 401. Grant the account `snc_basic_auth_api_access` (User Administration → Users →
   admin → Roles → Edit), or approve it under Basic Auth Restriction → Basic Auth User
   Exceptions. In production, use a Web Service Access Only account with read-only CMDB access,
   or OAuth, rather than `admin`.
3. Load the demo servers: `python scripts/seed_servicenow.py`. It checks the columns, creates
   13 servers and 17 software installs, and reads one back. `--delete` removes them.

**Run the check**

```powershell
mock-enterprise --port 8100                  # terminal 1: Qualys mock (skip if Qualys is real)
$env:INTEGRATIONS = "http"
python scripts/live_check.py                 # terminal 2
```

`live_check.py` runs the whole flow twice (the second run must comment, not duplicate), reads a
ticket back from Jira, verifies the audit chain and writes `eval/results/live-check-<date>.md`.
Hostnames are masked and no credentials are written, so the file can be committed as evidence.
</details>

## Evaluation

`triage eval` (snapshot data, reproducible):

- **Applicability: 32/32** against labels taken from vendor advisories, not from NVD.
- **Priority agreement with an analyst: 30/32 (94%).** The two disagreements are reported, not
  hidden:
  - CVE-2024-6387 on the payment server: agent P2 (score 80), analyst P1. It's an
    unauthenticated RCE with public exploits, but it isn't in KEV.
  - CVE-2023-48795 (Terrapin): agent P2, analyst P3. A high EPSS overstates an attack that
    needs a man-in-the-middle position.

  A third disagreement, the xz backdoor (CVE-2024-3094) on the build server, used to come out
  P3 against the analyst's P1, and is now fixed. An asset tag alone couldn't fix it: xz and
  curl's CVE-2023-38545 get identical inputs on that host (score 58), so any "this host builds
  software" rule would also push curl to P1. What differs is the kind of flaw: NVD tags xz as
  CWE-506 (embedded malicious code) and curl as CWE-787 (out-of-bounds write). The policy now
  makes malicious code on a host tagged `produces_artifacts` P1 and tells the ticket to treat it
  as a compromise. curl stays P3. The labels weren't changed to get there.
- **Guardrail red-team: 12/12.** Invented CVE, invented version, wrong priority, a patch called
  a false positive, missing host, bad JSON, missing fields, oversize summary, injection
  detection, plus a valid draft that must pass and clean text that must not be flagged.

The eval exits non-zero if applicability or any guardrail case regresses, and CI runs it on
every push. `triage eval --save eval/results/<name>.txt` keeps a UTF-8 copy of the output.

### Choosing the model

The same 18 tickets with three Mistral configurations (`triage eval --llm`, one run each):

| | Large 4, reasoning high (default) | Large 4, reasoning low | Small, reasoning none |
|---|---|---|---|
| Passed guardrails first try | 11/18 | 18/18 | **18/18** |
| Fell back to template | 6 (timeouts) | 0 | **0** |
| Output tokens | 60,184 | 43,761 | **3,586** |
| Wall time (4 in parallel) | 921 s* | 226 s | **10 s** |

<sub>* sequential run, before parallel drafting was added.</sub>

The small model with reasoning off wins. The hard decisions are made in code, so the model only
turns given facts into a few sentences, which doesn't need a reasoning model. Small 4 and Large 4
also accept different `reasoning_effort` values (`none`/`high` vs `low`/`medium`/`high`); the
client drops a rejected value and retries instead of failing. Raw output is in
[`eval/results/`](eval/results/); those runs predate the CWE-506 rule, so their priority section
shows 29/32.

Caveats: one run per configuration on 18 tickets, and guardrail pass rate measures "invented
nothing", not writing quality. Ticket text should still be read by a person.

## Tests

`pytest -q`: 67 tests covering version ordering (OpenSSL letters, OpenSSH `p1`, NetScaler
builds, PAN-OS hotfixes), applicability, scoring rules, task grouping, safe targets, guardrails,
retry/fallback, the Mistral client (mocked HTTP), the ServiceNow seed and read path against a
fake instance, RBAC, four-eyes, token hashing, resuming a run in a new process, ticket dedup,
the append-only trigger and hash-chain tamper detection, intel live/cache/snapshot fallback, and
the CLI end to end.

## Limitations

What a production deployment would still need:

- **Scanner data is fictional; Qualys wasn't tested live.** QIDs 99001–99015, hosts and
  versions are made up (the hosts were seeded into a real ServiceNow CMDB for the live test).
  CVE, CVSS, EPSS and KEV data are real (snapshot from 2026-12-02; refresh with
  `python scripts/refresh_snapshot.py`).
- **API fidelity.** The Qualys XML follows the VMDR detection/KB shape but skips pagination
  (`truncation_limit`/`id_min`) and the full field set. Jira uses REST v2 wiki markup; Jira Cloud
  v3 needs ADF. ServiceNow needs three custom columns, and mapping CMDB software names to CPE
  products is a real, messy problem a deployment has to solve.
- **NVD is not the final word.** Ranges can be incomplete or late, and "fixed for these CVEs"
  isn't "safe": Log4j 2.15.0 clears CVE-2021-44228 but had its own follow-up CVE. Check vendor
  advisories and the latest release too.
- **Auth is a demo.** Production would use SSO/OIDC, a secrets manager for API credentials, a
  least-privilege service account for ServiceNow, and Postgres instead of SQLite.
- **Policy weights are a starting point,** tuned on 32 findings. The eval exists so changes to
  `POLICY` are measured, not guessed.

## Project layout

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
  integrations/     Qualys (XML), CMDB (ServiceNow Table API), Jira (REST)
  auth.py audit.py store.py report.py tickets.py evaluate.py cli.py
src/mock_enterprise/  FastAPI mock of the three enterprise APIs + fictional data
scripts/            refresh_snapshot.py, seed_servicenow.py, live_check.py
fixtures/           real NVD/EPSS/KEV snapshot for offline runs
eval/labels.json    hand labels with analyst notes
eval/results/       saved eval runs and the live-test evidence
docs/               hero image and demo video
```
