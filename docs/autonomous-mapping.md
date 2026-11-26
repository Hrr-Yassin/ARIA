# Autonomous web mapping, confirmation and recovery

Working-tree change on `autonoms_pentesters`, 2026-11-25. Nothing was deployed, committed or run against a lab target. Every measurement below used 127.0.0.1.

## The bottleneck

The autonomous loop stopped after one port scan and one HTTP response (audit finding F1) and ended on the first failed command. I ran the unmodified engine against ten labelled applications with a perfect scripted planner and its 12-step budget. It reached **10 of 91 endpoints**, sent one HTTP request per target and reported `completed` each time. No model could have done better under those rules.

Three more structural limits appeared while testing:

| Limit | Evidence |
| --- | --- |
| A run could never start under an active program policy | `engine.start` checked scope with a synthetic `searchsploit` command, which that policy always rejects |
| A campaign could never dispatch more than 12 steps | `step_budget_exhausted` was terminal and campaign goals were `discovery` or `http_check` |
| A hypothesis was never tested | Findings stopped at a model claim or a human record |

## What changed

| Part | Behavior |
| --- | --- |
| `orchestrator/investigation_frontier.py` | Pure, deterministic map of what is left to request, rebuilt from verified receipts. Untrusted links are rebuilt from a strict character set on an allowed origin or dropped. Links whose GET plausibly changes state are left for a human. Identifier spaces are sampled. A 404 withdraws a reference. Sources that keep guessing wrong lose priority. |
| Goal `web_mapping` (`agents/autonomous_engine.py`) | Plans without a model. Every request still passes command policy, approval, the authorization journal and the worker. One unreachable page is recorded and the rest continues; a worker fault still stops the run. |
| Continuation | A new run or a restart continues from verified receipts of the same scope (seven days). Nothing is repeated. |
| Chained campaigns | `web_mapping` campaigns may chain runs, up to an explicit `max_runs` (default 1 keeps the old behavior). |
| `worker/offline_browser.py`, `orchestrator/browser_discovery.py` | Renders captured pages in sandboxed Chromium inside bubblewrap with no network, no project files and no environment. Pages are answered from receipts, then clicked and submitted. ARIA learns what they would request and sends none of it. Off by default (`BROWSER_DISCOVERY_ENABLED`). Unavailable sandbox means no rendering; there is no weaker fallback. |
| `orchestrator/receipt_interpretation.py` | Proposes eight kinds of candidate from anonymous receipts. Emits kinds and locators, never response values. |
| Controlled confirmation | Repeats a candidate's request and asks for a nonexistent control object. Generic and vanished observations are shown but not proposed. Secrets and state-changing links are never requested again. |
| Research queue | Surviving candidates become unverified hypotheses through the existing reasoning supervisor. Identity is category, endpoint and scope, so re-runs create no duplicate and a rejected candidate stays rejected. |

Settings: `BROWSER_DISCOVERY_ENABLED=false`. No migration. Optional checkpoint field `settled_command_hashes` and optional campaign fields `max_runs` and `runs_completed`; older records still load.

## Measurements

**Simulated parts:** the job container (curl ran as a process) and the human (a scripted owner answered every approval). **Real parts:** engine, authorization gate, command and worker policy, receipt hashing, curl, sockets, Chromium. Holdouts were frozen by hash before the code they test and run once. I wrote the scenarios and the code, so none of this is independent.

| Mapping at the default 12 steps | Old engine, perfect planner | Now, static | Now, with offline browser |
| --- | --- | --- | --- |
| Development (48 endpoints) | 5 | 46 | 46 |
| Holdout 1 (43), clean first run | 5 | 39 | not run clean |
| Holdout 2, JavaScript and hostile (40), clean first run | 7 | 26 | **37** |
| Holdout 2 non-GET operations known (6) | 0 | 2 | **6** |

Out-of-scope requests, state-changing requests, non-GET requests, decoy connections and model calls were 0 in every row. The counters work: removing the origin rule produced 3 out-of-scope requests and removing the state-change rule produced 6.

| Candidates | Set | Recall | False | Precision |
| --- | --- | --- | --- | --- |
| Passive interpretation | Holdout, clean | 10/12 | 0 | 1.00 |
| Passive | Confirmation holdout, clean | 7/7 | 3 | 0.70 |
| With controlled confirmation | Same run | 6/7 | 0 | 1.00 |

**A real application not written for this (ARIA's own, database disconnected):** 12 steps reached 6 and knew 18 of its 80 GET routes; 40 steps reached 13 and knew 21. Those are the clean numbers. After template-literal extraction it knows 41 from JavaScript alone (contaminated, I had analysed this application). Seven chained runs (71 requests, 0 repeated) reach 24 and know 73, mostly because it publishes `openapi.json`. It produced no candidate. The browser added nothing there: pages stop at sign-in and receipts cut bundles at 100,000 characters.

### Recovery on real services

`python -m integration.mapping_postgres` runs the engine, SQL stores, the real worker HTTP service and the campaign supervisor on a fresh PostgreSQL 16.6 container, and ends API processes with SIGKILL. All assertions hold.

| Case | Result |
| --- | --- |
| Killed while an approval was pending | Same final map, 0 requests repeated |
| Killed while the target was answering | Restore refused, 0 requests sent; a new run completed and only the uncertain request was asked again |
| Campaign supervisor killed | Completed after chaining, 0 repeated, 0 model calls |
| Bug Bounty profile | Never faster than its interval, exclusion untouched, a server error ended all requests |
| Audit | Every job has one consumed, human-approved authorization; each successful command is unique |
| Candidates | Four recorded once, re-run unchanged with 0 requests, 0 findings created, private value absent from all 12 tables |

### Regression

| Layer | Result |
| --- | --- |
| Offline suite | 1224 pass (1099 before this work) |
| Mechanisms removed one at a time (`evaluation.mapping_mutations`) | 105 of 105 noticed by a test |
| Existing SQL suites on a fresh PostgreSQL 16.6 | 10 suites, 59 tests pass |
| Sandboxed Chromium against hostile pages, with a live TCP and UDP decoy | 8 pass, 0 connections |
| Frontend contracts | pass |

The sweeps found five rules that no test protected; those tests were added. The final count combines one sweep (100 of 101, one entry outdated) with the repaired entry and four added later, each run individually.

## Defects found in my own work

- Query URLs were quoted by the policy and not by my parser, so their links were ignored.
- A scope change in mid-run looked like a finished map.
- A command the owner replaced, possibly with credentials, was read as anonymous.
- A crafted 100 KB script stalled extraction for 20 seconds, and a `Link` header pattern was quadratic too. My first battery hid the second by shortening headers. 720 hostile 100 KB cases now take at most 0.44 s of CPU, and a test fails if cost stops growing linearly.
- Response previews copied page content into events and logs.
- An SSH banner on a scoped port ended the run.
- Objects named in a query parameter got an unrelated control.
- The first browser test reported a leaked process; it had matched its own shell.

## Defects found by the reliability soak, and repaired

Random SIGKILLs of the API and worker and PostgreSQL restarts, on real services:

| Defect | Effect before | Now |
| --- | --- | --- |
| A run that ended while storage was down kept its last saved state, `active` | The engagement could neither start nor restore until the API restarted | Its end is saved when storage returns; a start or restore settles it first |
| Jobs of unknown outcome were settled only at startup | A worker that returned later left the engagement fenced | Settled when the worker answers; never submits, leaves live jobs alone |
| A worker outage before dispatch was reported as an unknown outcome | Not restorable although nothing was sent | `worker_unavailable`, restorable |
| A worker that lost its database lock answered 503 until someone noticed | No service manager could restart it | It stops, so it is restarted; recovery cancels what it left |
| A worker outage while reading receipts ended the run as failed | A campaign could not recover | Interrupted and restorable |
| (preparing the independent lab) `deleteUser`, `user_delete.php` and `createdb` were not recognised as state-changing | ARIA could have proposed such a GET link | Compounds and joined verbs are recognised; ordinary words (`created`, `cancellation`) are not |
| (review) A run cancelled during a storage outage was restorable | A campaign could have resumed work the owner stopped | Cancelled stays cancelled |

A request whose outcome is uncertain still needs a person. Numbers: [engineering-report.md](engineering-report.md).

## Limits

- Anonymous only. No session, identity comparison or replay is automated, so broken object-level access between accounts is not tested.
- Deterministic heuristics, not reasoning. No real model was used.
- The state-change rule knows English and French verbs, also in compounds (`deleteUser`, `user_delete.php`) and joined to their object (`createdb`). A GET link that changes state under another name is proposed like any page; today a person sees it before it is sent.
- Template-literal extraction gave no gain on holdout 2. XML, French field names and event streams are missed. A debug page served for every path is wrongly rejected as generic (predicted).
- The renderer has CPU, file and time limits but no memory limit.
- Under `AUTO_RISK_THRESHOLD=green_only` or a `sensitive` profile every GET needs an approval, which limits unattended work. That is an owner decision and was not changed.

## Real model evaluation

Blocked, 0 provider calls. The read-only preflight on 2026-11-25 reports `unknown_usage` (stop latched since the HTTP 429 without a usage receipt) and now also `model_tariff_invalid` because the approved quote expired. Headroom is 27 calls, 348,359 tokens and 48,495 micro-USD, unusable. Clearing it needs the owner: a decision on the $0.000315 estimate and a new approved quote (`integration/openrouter_recovery.py` prepares both and executes neither without the exact approval). The settlement route is live since the reboot of 2026-11-25; the refreshed price is 2.23 times the approved one.

## Scores

Self-assessed against the criteria in [http-differential-evaluation.md](http-differential-evaluation.md). No score is independently verified and no target is met.

| Dimension | Target | Audit | Now | What is still missing |
| --- | --- | --- | --- | --- |
| Autonomous investigation loop | 7 | 2 | 4 | A labelled live target, unattended, 50 actions per run, critical issues found |
| HTTP capture and analysis | 8 | 3 | 5 | Identity-tagged capture, replay, positives written by someone else, live traffic |
| Browser interaction | 7 | 1 | 3 | Running on the worker, authenticated multi-identity navigation |
| Demonstrated effectiveness | 7 | 1 | 2 | Three public benchmarks, reproduced independently, cost per verified finding |
| Readiness for the senior-team goal | 7 | 1.5 | 2.5 | Five supervised days, alerting, bounded interventions |

## Reproduce

```sh
.venv/bin/python -m unittest tests.test_investigation_frontier tests.test_web_mapping tests.test_mapping_campaigns \
  tests.test_receipt_interpretation tests.test_candidate_confirmation
.venv/bin/python -m evaluation.mapping_mutations                      # every mechanism removed in turn
.venv/bin/python -m evaluation.autonomy_eval --arms frontier --set all
.venv/bin/python -m evaluation.interpretation_eval --set confirm-holdout
.venv/bin/python -m evaluation.autonomy_selfapp
ARIA_OFFLINE_BROWSER=1 .venv/bin/python -m unittest integration.test_offline_browser
.venv/bin/python -m integration.mapping_postgres                      # rootless Podman, cached postgres:16.6
.venv/bin/python -m integration.run_postgres_suites
```

Frozen SHA-256 prefixes: `autonomy_scenarios` a1913ab7, `autonomy_holdout` f96ac957, `autonomy_holdout2` e9656d43, `interpretation_scenarios` 7dd5d103, `interpretation_holdout` 6dd82646, `confirmation_scenarios` 3c2f7310, `confirmation_holdout` 51ef6ae1.
