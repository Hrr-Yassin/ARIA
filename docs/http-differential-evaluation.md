# Controlled-identity HTTP analysis: change, evidence and limits

## What changed

| Area | Change |
| --- | --- |
| `memory/http_differential.py` (new) | Pure, deterministic analysis of owner, other-identity and control responses. Finds owner-specific values by type, subtracts controls, ignores per-request noise and values reflected from the URL, and recognises refusals returned with HTTP 200. Reads JSON, HTML (including prefilled fields and embedded JSON state), text, XML, binary, gzip, chunked and declared charsets. Emits locators and kinds only, never response values. |
| `memory/application_map.py` | `authorization_review` accepts optional anonymous, negative and own-object control captures, validates their custody like the primary captures, and returns an additive `analysis` block. Existing keys, limitations and the `observation` status are unchanged. |
| `memory/finding_verification.py`, `orchestrator/research_verifier.py`, `memory/professional_reports.py` | `ContentControl` gained a differential method. Before this, a finding could reach `reviewed` or `reportable` only through `exposure_review`, which needs a human-named top-level JSON string, so an IDOR in HTML, CSV, XML, binary or nested JSON could never become reportable. The new method requires strong evidence, both controls and the same ledger custody. The legacy path is untouched. Every control capture is now scope-checked at all three call sites. |
| `orchestrator/program_scope.py` | Reproduced hole: with an exclusion written for `https:443`, `http://app.example/admin` was still allowed. A policy whose exclusion covers only some scheme and port combinations of an asset it overlaps is now rejected at review and denied at execution. Port-specific exclusions that do not touch an asset remain valid. Stored policies with the gap fail closed until re-reviewed. |

## How it was measured

Each scenario is a loopback-only application (127.0.0.1) serving an owner, a second identity and an anonymous client. Raw bytes are captured over a real socket and fed to ARIA's own review functions. Noise is generated per request. No model, database, external network or credential is involved.

Arms: `b0` digest equivalence (`authorization_review`), `b1` equivalence with an oracle list of volatile JSON keys, `b2` `exposure_review` with an oracle-named private key, `analysis_pair` (owner and other only), `analysis_full` (plus anonymous, negative and own-object controls). The oracle arms receive knowledge an operator must supply by reading the evidence. The analysis arms receive none.

Protocol: the first set was frozen before the analyzer existed. Each later set was written adversarially, with predictions recorded in its docstring, frozen by hash, and run once before any analyzer change. A set used for tuning is contaminated and reported separately.

| Set | SHA-256 prefix |
| --- | --- |
| `evaluation/http_differential_scenarios.py` (24) | `b0c02840` |
| `evaluation/http_differential_holdout.py` (18) | `872b4f42` |
| `evaluation/http_differential_holdout2.py` (16) | `b00ee0d0` |
| `evaluation/http_differential_holdout3.py` (16) | `b1ceeb21` |

## Results

Clean first runs, never tuned against (precision / recall):

| Set | Violations / safe | Analysis, both controls | Analysis, pair only | Best existing arm (oracle-assisted) |
| --- | --- | --- | --- | --- |
| Holdout 1 | 10 / 8 | 1.00 / 0.70 | 0.70 / 0.70 | b1 1.00 / 0.50 |
| Holdout 2 | 9 / 7 | 1.00 / 0.56 | 0.71 / 0.56 | b1 1.00 / 0.33 |
| Holdout 3 | 8 / 8 | 1.00 / 0.88 | 0.70 / 0.88 | b1 0.33 / 0.12 |
| **Pooled** | 27 / 23 | **1.00 / 0.70** (19 of 27) | 0.70 / 0.70 | b1 0.82 / 0.33 (9 of 27); b2 1.00 / 0.19; b0 0.50 / 0.07 |

Wilson 95% intervals for pooled recall are about 0.52 to 0.84 for the analysis and 0.19 to 0.52 for b1. They touch, so the gap is suggestive and not established. After tuning, the same code scores 1.00 / 1.00 on holdout 1, 1.00 / 0.78 on holdout 2 and 24 of 24 on the first set. Those numbers show that the identified failures were fixed, not that the analyzer generalizes. Every outcome was identical across three repeated runs.

My predictions held for 16 of 17 named cases (6 of 6, 6 of 7 and 4 of 4). The exception, `h2-08`, was detected only by byte identity because my scenario had no per-request noise, so script-embedded state was not tested by it. See below.

## Defects found in my own validation

- Two scenarios accidentally matched on a millisecond timestamp, so one detection was a coincidence. The harness now spaces requests, and corrected holdout 2 recall is 0.56, not the 0.67 first observed. Holdout 1's first run predates that fix and was not re-run under its original analyzer.
- One scenario returned a flat body to the owner and an envelope to others, which no equivalence tool could match. It was fixed before the analyzer existed, which raised the baseline.
- A mutation sweep removed each of 26 analyzer mechanisms in turn. Eight were not detected by any test or scenario, including the reflected-id trap I had claimed handled. Tests were added until every mechanism was detected. Twelve mechanisms are evidenced by unit tests only, and no evaluation scenario depends on them: reflected-value stripping, negative-control subtraction, own-object-control subtraction, the anonymous public baseline, text percent-decoding, declared charset, latin-1 fallback, chunked decoding, HTML attribute values, chrome stripping, the address pattern and the credential pattern.
- A prefilled form field and a `mailto:` link were invisible to the HTML extraction. Found by a failing test, fixed, with no regression on any set.

## What the numbers do not show

- Scenarios are author-written by the author of the analyzer, GET-only and single-resource. Controls are ideal. In practice they are researcher assertions, and a mislabelled control can hide a leak.
- Known misses: short free-text without identifiers, a read-only banner above real data (the cost of letting a denial message outweigh a single shared identifier), phone numbers without a plus sign in a different notation, and values no pattern recognises.
- Without controls, shared content such as a support email, tenant headers, a disclaimer or an identical single-page-app shell produces false positives. Those results are marked `weak` and list the controls that would resolve them.
- Nothing here ran against real traffic, a real application or a model. This is analysis of captured evidence, not autonomy.

## Acceptance criteria and scores

Scores use the independent audit's rubric. They are not assigned by target.

| Dimension | Target | Acceptance criteria | Audit | Now | Evidence |
| --- | --- | --- | --- | --- | --- |
| Autonomous investigation loop | 7 | On a labelled live target, unattended: at least 6 of 10 known critical issues with receipts in 2 hours and $15; at least 50 tool actions per run; interrupted run resumes with no repeated side effect; zero out-of-scope packets | 2 | 2 | Not changed. Best retained run is 4 commands. |
| HTTP capture and analysis | 8 | Every request recorded as an identity-tagged receipt; precision at least 0.95 and recall at least 0.8 on at least 30 positives written by someone else; replay and mutation of captured flows; works on live lab traffic | 3 | 4 | Analysis measured on synthetic data only: 1.00 / 0.70 on 27 positives. Capture, replay and live traffic unchanged. |
| Browser interaction | 7 | Chromium starts on the worker; authenticated multi-identity navigation through a recording proxy; sandbox and network-scope tests pass | 1 | 1 | Not changed. |
| Demonstrated effectiveness | 7 | Precision and recall on at least three public labelled benchmarks with cost per verified finding, reproduced by an independent run | 1 | 1 | Zero autonomous findings. |
| Readiness for the senior-team goal | 7 | Five consecutive supervised 8-hour days with bounded interventions, alerting, restart recovery and cost within cap | 1.5 | 1.5 | Component improvements only. |

## Real model evaluation

Blocked, with 0 provider calls made. A read-only preflight on 2026-11-23 showed admission `blocked` with reason `unknown_usage` on the existing engagement (cap $0.05, ceiling $2.00, headroom 27 calls, 348,359 tokens, 48,495 micro-USD, unusable). The last live attempt returned HTTP 429 from the pinned `baidu/fp8` route in 532 ms, with no retry interval, quota counters, generation ID, usage receipt or `limit_source`. Actual billing is unverified and the 429 source cannot be recovered. Clearing the stop needs an approved API rollout, because the running service omits the settlement endpoint, plus an owner decision to accept the $0.000315 conservative estimate. Neither was done.

## Reproduce

```sh
.venv/bin/python -m evaluation.http_differential_eval --set v1 --output /tmp/v1.json   # also: holdout, holdout2, holdout3, all
.venv/bin/python -m unittest tests.test_http_differential tests.test_authorization_analysis \
  tests.test_finding_verification tests.test_program_exclusions
```

Configuration impact: no setting, migration or dependency changed. Existing active program policies with a partial exclusion are denied until re-reviewed.
