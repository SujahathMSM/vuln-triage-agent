# Live integration check, 2026-12-03 18:19 UTC

Produced by `scripts/live_check.py`. Hostnames masked; no credentials recorded.

| System | Mode | Host |
|---|---|---|
| Qualys | mock (local FastAPI) | `127.0.0.1` |
| ServiceNow CMDB | LIVE | `<instance>.service-now.com` |
| Jira | LIVE | `<instance>.atlassian.net` |

| Check | Result | Detail |
|---|---|---|
| CMDB: assets loaded | pass | 53 servers, 17 software installs (from cmdb_software_instance) |
| CMDB: custom field u_produces_artifacts read | pass | srv-build-01 produces_artifacts = True |
| Jira: tickets created | pass | 18/18 created |
| Policy: xz on build host is P1 (needs CMDB tag + NVD CWE) | pass | xz task priority = P1 |
| Jira: read-back matches (summary, labels, priority) | pass | VULN-1: priority Highest, labels 5, due 2026-12-10 |
| Jira: re-run comments instead of duplicating (search/jql) | pass | 18 commented, 0 created |
| Audit: hash chain intact | pass | 95 entries |

- Tasks per run: 18; tickets created: VULN-1, VULN-2, VULN-3, VULN-4, VULN-5, VULN-6, VULN-7, VULN-8, VULN-9, VULN-10, VULN-11, VULN-12, VULN-13, VULN-14, VULN-15, VULN-16, VULN-17, VULN-18
- Ticket writer: `mistral:mistral-small-latest@none`; threat intel: auto
- Total time: 162 s

**Overall: PASS**
