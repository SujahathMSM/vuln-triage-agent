# Saved eval runs

Output of `triage eval --llm` on 2026-12-03. Same 18 tickets each time; only the model or
its reasoning setting changes. See "Choosing the model" in the main README.

| File | Model | Reasoning | Result |
|---|---|---|---|
| `2026-12-03-large-reasoning-high.txt` | Mistral Large 4 | high (API default) | 11/18 first try, 6 timeouts, 921 s, one at a time |
| `2026-12-03-large-reasoning-low.txt` | Mistral Large 4 | low | 18/18, 226 s |
| `2026-12-03-small-reasoning-low-rejected.txt` | Mistral Small 4 | low | 0/18: the API rejected `low` (Small 4 takes `none`/`high`); all fell back to the template |
| `2026-12-03-small-reasoning-none.txt` | Mistral Small 4 | none | 18/18, 10 s |

These runs predate the CWE-506 rule, so section 2 shows 29/32 priority agreement (now 30/32).
The rejected run is kept on purpose: the eval caught a real integration bug, and no broken
ticket reached Jira.

New runs: `triage eval --llm --save eval/results/<date>-<model>-<setting>.txt` (writes UTF-8;
PowerShell's `Tee-Object` writes UTF-16, which GitHub can't display).
