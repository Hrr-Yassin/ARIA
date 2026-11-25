# Passive laboratory validation

Branch `autonoms_pentesters`, baseline `6f9e1c1`. This report covers the continuation after the [previous engineering report](mission-next-phase-results.md). Existing worktree changes were preserved.

## Provider and budget

The normal local API returned HTTP 200 for `labadmin` and reported its administrator role and two active saved OpenRouter records. The historical engagement's budget endpoint returned HTTP 200. Its configured selection is `openrouter` with `deepseek/deepseek-v4-flash`.

| Readback | Observed value |
| --- | --- |
| Application spending cap | $0.050000 |
| Reservation headroom | 28 calls, 359,156 tokens, $0.048810 |
| Approval record | Present |
| Admission | Undetermined for a specific request, with no snapshot reasons |
| Stored OpenRouter quote | Unexpired at readback, expires 2026-11-24 00:26:37 UTC |

The public provider API connection failed from the runner. OpenRouter's public model page listed the selected model and advertised $0.01456 per million input tokens and $0.02912 per million output tokens for a discounted route. Other listed routes charged different rates. Public prices do not establish the rate for a specific ARIA request. [OpenRouter model pricing](https://openrouter.ai/deepseek/deepseek-v4-flash)

Both retained HTTP 429 attempts lacked saved provider diagnostics and quota headers. Their cause is undetermined. Earlier read-only key checks verified provider authentication and identical per-key limit headroom. Account credits, upstream quota and model-specific availability for this account remain unverified. The two previously observed key limits are not additive evidence. The application cap, reservation balance and provider-side key limits are distinct controls.

This continuation made zero authenticated OpenRouter requests and zero inference requests. No provider usage receipt was generated. Verified additional inference expenditure was **$0.00**. An approval record and available reservation headroom do not establish approval for this exact evaluation. No budget mutations or tariff refresh were performed.

## Implemented changes

The OpenRouter HTTP 429 diagnostic persistence path now discards free-form provider messages, codes and metadata. The old printable-character filter could preserve reflected request data. Diagnostics retain bounded numeric headers and error codes, plus a fixed reason hint for recognized message wording. The reason hint is an indicator whose accuracy depends on the provider message. The change applies to newly generated diagnostics and does not rewrite retained attempts. No retry behavior or admission rules changed.

The new regression supplies private fixture text through the response message, metadata, code and headers and verifies that only the fixed reason hint and bounded fields survive.

## Native tooling

The repository registers all four adapters. Retained receipts and build artifacts establish historical states. Current installation and active advertisement were not probed. Engagement authorization and successful tool execution were not tested. No deployment changes or tool restorations were made.

| Tool | Retained status | Startup assessment |
| --- | --- | --- |
| Katana | Failed receipt, historical exit 137 | The source uses a 256 MiB cap. Memory pressure is consistent with exit 137. A runtime OOM marker was not retained in the summarized receipt. |
| Playwright | Failed receipt | The historical failure was at Chromium sandbox startup. Offline validation preserves fresh sandboxed contexts and the closed network contract. Kali startup remains unverified. |
| ZAP | Version probe only | Temporary storage was reported insufficient during passive preparation. Source allocates 128 MiB of temporary storage to the larger profile. No successful passive receipt or fresh measured storage threshold is available. |
| SQLmap | Failed receipt at isolated startup | The retained summary does not establish which dependency or startup stage failed. The applicable limits and pinned dependencies are present in source. No tool run was attempted. |

The resource enforcement and pinned runtime envelope tests passed using offline fixtures. They establish software behavior for the configured limits and do not establish runtime capacity on Kali.

## Passive reasoning and collaboration

The frozen blinded-evidence scorer and research lifecycle tests passed. Covered behavior includes rejecting invalid citations, separating fixture assessments from independent reviews, and invalidating queued hypotheses after evidence or scope changes. No new human or model-reviewed submissions were scored, so this continuation has no new accuracy or false-positive estimate.

Two existing saved-evidence coordination tests passed. One verifies overlapping passive reviews, release of a dependent task, and prior-claim attribution. The other verifies restart recovery without duplicate events or dispatch. Their mocked results establish software contracts. This continuation added no event-driven reevaluation mechanism or real specialist benchmark.

## Reproduction and remaining work

- `.venv/bin/python -m unittest tests.test_openrouter_transport tests.test_blinded_evidence tests.test_research -q` passed 25 tests.
- Five focused worker-resource, browser-context, adapter-envelope and saved-review coordination tests passed.
- `git diff --check` passed.
- The prior visible Chromium and full offline results remain in the earlier report. This continuation changed no browser code and did not rerun those suites.
- Applying the new diagnostics to the running API requires deployment approval. Any worker image or runtime change requires separate owner approval. No full native-tool or live model acceptance is claimed.

## Latest engineering checkpoint

The authenticated budget readback and latest owner-scoped `model_limits` audit entry both report 50,000 micro-USD. The audit entry has human involvement recorded, and the engagement records approval at 2026-11-23 00:32:16 UTC. The application reads this saved cap. The mission-wide spending authorization does not update it. No cap change was needed for metadata checks and none was requested or applied.

There were no reported admission blockers or configured-model prerequisites at readback. The request-independent floor was 8,192 tokens and $0.000239. Available reservations covered that floor. Exact admission still requires the request's input and output reservation, applicable sharing policy, and any task or campaign limit. No inference request was submitted.

ARIA's existing quote-discovery function verified the saved key, account-visible model catalog and structured-output endpoint metadata. It returned $0.01456 per million input tokens and $0.02912 per million output tokens. The conservative rate matched the saved tariff at 29,120 micro-USD per million tokens. The three authenticated provider metadata GETs incurred $0.00 in inference charges and did not persist a new quote. The original 429s remain unexplained.

Malformed stored tariff maps, records, missing rates and incorrectly typed rates now fail with HTTP 409 `model_tariff_invalid`. Previously some malformed records could raise an unhandled exception or accept a value that only compared equal to the approved integer. The approval, admission and reservation rules remain in force. The targeted command `.venv/bin/python -m unittest tests.test_provider_tariffs tests.test_engagement_budget -q` passed all 38 offline tests, including the new regression.

Read-only API checks confirmed an online worker and a matching advertised typed contract. Katana, Playwright, ZAP and SQLmap each appeared in the ten-entry registry with worker availability false and no declared version or image ID. The API readback establishes that these four profiles are currently unadvertised. It does not establish the contents of images on the worker host. Before and after worker readiness was unchanged by this code-only checkpoint. The historical failure assessments above remain provisional where direct runtime evidence is missing.

No new reasoning capabilities, live worker launches, browser changes, deployments or commits were made in this checkpoint. The requested event-driven evidence reevaluation and independent review measurements remain open. Release of the local API fixes requires owner deployment approval.

## Retained-evidence reevaluation

Previously the research read path detected changes to an existing evidence snapshot or scope, and the reasoning engine advanced when the autonomous review supplied a new cycle. A newly saved knowledge observation with a contradiction link did not change a research hypothesis or create passive follow-up. The knowledge store retains receipt-derived observations, the specialist integration produces campaign-bound tasks, and the findings store owns independent verification. Neither campaign execution nor findings verification was modified for this change.

The owner-scoped team ledger now processes a knowledge observation that cites hashed catalog evidence and explicitly contradicts earlier knowledge. It matches hypotheses by their saved evidence references, rejects source, job and capture aliases as independent counterevidence, and writes a new inconclusive hypothesis revision with links to the triggering knowledge event, cited snapshots and queued review. The revision and review task commit with the knowledge event under the existing engagement row lock. Replay with the same request ID returns the existing event. A different request ID for the same conflict preserves the knowledge entry while creating no additional hypothesis revision or review task. The existing task cap and hypothesis history cap still apply.

The generated task asks for an evidence-linked explanation and missing controls. It uses the existing saved-review coordinator, which requires explicit owner dispatch and supports two overlapping independent reviews with dependency-aware challenge review. Saving evidence starts no provider call or worker operation. The update records uncertainty and clears the hypothesis's current confirmation link. It makes no assertion about the underlying finding's independently audited status.

This trigger uses an explicit contradiction link between knowledge observations. Cataloging an unannotated artifact alone does not infer a contradiction. The new test uses deterministic in-memory ledger fixtures for commit and replay. A fresh coordinator runs the generated review and dependent challenge with two mocked model responses, then a second fresh coordinator replays the batch without an additional model call. The test asserts zero worker calls and zero verified findings. Existing mocked coordinator tests cover parallel reviews, dependent release, rejection of invalid citations, foreign-owner denial, cancellation and restart behavior. No live PostgreSQL restart, provider inference or native tool operation was performed in this phase.

Reproduce focused validation with `.venv/bin/python -m unittest tests.test_research tests.test_team_tasks tests.test_blinded_evidence -q` (49 passing tests), followed by `.venv/bin/python -m unittest discover -s tests -t . -q` (1,031 passing tests in 49.189 seconds on the final code).

### Conditions for native profile acceptance

The latest authenticated registry readback placed all four profiles in the registered and unadvertised state. The historical pinned images and failure receipts are listed in [tool adapters](tool-adapters.md). Restoring an advertisement requires separate owner deployment approval, matching API/worker contracts, and a verified receipt from an eligible fixture under the unchanged execution policy.

| Profile | Evidence needed before acceptance |
| --- | --- |
| Katana | Distinguish runtime OOM from another SIGKILL with container state and the cgroup OOM counter. Establish peak memory on an approved fixture under the existing cap before proposing a resource change. |
| Playwright | Verify the pinned browser and libraries and capture the non-root sandbox launch result inside the intended container policy. Keep Chromium sandboxing and existing container isolation enabled. |
| ZAP | Measure scratch usage for pinned JRE and add-on initialization and single-HAR passive processing. Any larger temporary-storage envelope requires explicit approval and a separate passive receipt. |
| SQLmap | Localize the historical pre-command failure to image resolution, container creation, start or entrypoint using restricted runtime diagnostics. Verify the pinned image and startup prerequisites without sending probes. No successful runtime claim is made. |

No infrastructure, budget, credential or goal status changed. OpenRouter requests and expenditure in this phase were zero.

## Disposable PostgreSQL acceptance

The new `integration.test_evidence_reevaluation_postgres` test passed against a fresh loopback-only PostgreSQL 16.6 container on Alembic revision `0005`. It used ARIA's actual SQL catalog, knowledge, research, team ledger, and recovery methods. The database was `aria_evidence_test`. Synthetic fixtures and mocked model responses supplied the input. No production database was migrated or modified, and the disposable container was removed after the run.

| Check | Observed database-backed result |
| --- | --- |
| Atomic commit | Two successful contradictions each produced three contiguous events for knowledge, hypothesis revision and queued task. Hypothesis revisions 1, 2 and 3 appeared at ledger sequences 5, 8 and 11. |
| Concurrent submissions and duplicates | Three concurrently submitted requests across independent sessions produced two distinct conflicts and one idempotent response. Replaying one conflict with a new request ID added only its knowledge event. |
| Rollback | An injected duplicate primary key caused PostgreSQL to reject the commit after all three events had been staged. SQL readback matched the entire pre-attempt event list. |
| Isolation and stale revision | Cross-owner access returned 404, cross-engagement references returned 422, and an edit using revision 1 after the conflict updates returned 409. The second engagement retained an empty ledger. |
| Recovery and dependencies | A fresh interpreter ran recovery and read both parent tasks as queued at hypothesis revision 3. The explicit batch produced two parent analyses and two dependent challenges. Each challenge's mock recorded its parent already analyzed in SQL. |
| Replay after recovery | A separate interpreter ran recovery and replayed the completed batch. All four tasks remained analyzed, with zero additional model calls. |
| Execution boundary | The 23 retained decisions were all team events. No worker invocation, execution authorization record, or verified finding was created. |

The test exercised fresh application processes with pending and completed work. It did not kill a process during an in-flight model call or restart PostgreSQL itself. The four review responses were mocked. Actual provider calls, native tool executions and inference expenditure were zero.

For reproduction, provision a fresh loopback-bound disposable database as described in [integration setup](p2-status.md). With its `DATABASE_URL` set to a database ending in `_test` and disposable application secrets exported, run `ARIA_INTEGRATION=1 ARIA_EVIDENCE_SQL_RESULT=/tmp/aria-evidence-result.json .venv/bin/python -m unittest integration.test_evidence_reevaluation_postgres -v`. The test upgrades the disposable schema and retains the exact ledger rows, recovery states, mock call dependency records, and rollback baseline in the chosen artifact. The acceptance run took 7.429 seconds. Local artifacts are in `.local-lab/evidence-postgres/aria-evidence-a9d7d7ee3e0b/`.

## Automatic conflict discovery

Cataloging a new retained Burp HTTP capture with a timezone-aware `observed_at` can now create an evidence conflict candidate without an explicit contradiction link. The catalog verifies the sealed source against its capture digest. Only bodyless GET and HEAD captures without query strings are eligible. The detector uses exact request bytes, including authentication and session headers where present, as a keyed comparison fingerprint. It excludes raw request data, credential material and fingerprints from candidate records. Unknown observation time or unsupported capture context prevents a match. The system treats timestamps as owner-supplied, and does not infer a principal's role or server-side session state from HTTP.

Each lookup uses the primary key of a bucket scoped to the engagement, scope digest, normalized endpoint and method. It compares at most 16 prior entries. A differing request context, expired or changed source, duplicate capture, or time separation greater than 60 seconds cannot create a review. A success response paired with HTTP 401 or 403 within that window can create one candidate per catalog operation. Other status differences remain ambiguous. Older captures are not backfilled. The catalog write still uses the existing ledger materialization and engagement lock.

The evidence record, index update, candidate, and passive task commit atomically. The candidate retains evidence snapshots, observed times, status codes and uncertainty. Human disposition is owner-only and revision-checked. Mission Control shows candidates under Investigation with linked evidence, status codes, observation times, uncertainty, disposition and the linked task's status. Candidate creation does not change a hypothesis, verify a finding, start a model review or create an execution authorization. Explicit contradictions retain their existing behavior.

| Frozen benchmark, 13 unannotated pairs | Precision | Recall | False positives | Missed candidates |
| --- | --- | --- | --- | --- |
| Automatic detector | 2/2 | 2/2 | 0/11 | 0 |
| Explicit-link baseline | Undefined, no predicted candidates | 0/2 | 0/11 | 2 |

The automatic detector left five pairs incomparable and two ambiguous. It also distinguished one request context change, one temporal difference, one duplicate and one consistent status pair. The labels cover the intended behavior of a small engineering-authored cohort. These results do not estimate production accuracy or measure vulnerability detection.

All 1,032 offline tests passed. TypeScript and frontend contract checks passed. The candidate panel was not tested in a browser in this phase. Both disposable PostgreSQL tests passed on PostgreSQL 16.6. The automatic test exercised concurrent alias submissions, failure after SQL flush before commit, injected response loss after commit, duplicate delivery, application recovery, owner denial and stale disposition rejection. After restarting the disposable PostgreSQL server, a fresh application process read back the same committed human disposition and queued task. Database and restart evidence is in `.local-lab/evidence-postgres/aria-evidence-20c71e515d09/`.

No native worker, target, provider or production service was invoked. Actual API expenditure was $0.00. The previous blocked goal status was preserved.

## Context-aware HTTP comparison and visible Mission Control

The saved-evidence detector now accepts scoped, bodyless Burp GET captures with a query. It fingerprints a lossless ordered representation of the query. Names, values, multiplicity, order, empty values, separators, and wire encoding remain distinct. This intentionally abstains on some requests that an application might interpret as equivalent. A separate keyed digest distinguishes changes in captured authentication and session headers from other request differences. Missing headers indicate only that none were observed. Identical captured bytes do not prove equivalent server-side identity, role or state. The existing queryless GET/HEAD detector remains available. State-changing methods remain excluded.

The selected-capture import uses storage-only scope validation so a query separator can be retained as evidence. Execution still validates the complete URL under the previous policy. A focused regression exercises a stored duplicate-key query, rejects an out-of-scope capture, and confirms the existing replay restriction. Neither comparison hashes nor candidate explanations contain raw query values, cookies or authorization headers.

Comparison results include a reason and available evidence references for duplicates, candidate conflicts, changed query or credential context, temporal variation, ambiguous status differences, and incomparable captures. Only candidates are persisted as review work. Candidate creation does not revise hypotheses or confer execution authority.

The production frontend bundle was staged against a loopback FastAPI app and fresh PostgreSQL 16.6 database. Visible sandboxed Chromium 156.0.8078.4 verified both evidence references, source observation times, detection explanation, uncertainty, queued and analyzed states, and disposition read/write compatibility. A stale edit returned HTTP 409 and retained its draft. A fresh server instance and browser context reloaded the committed disposition. A second signed-in owner received HTTP 404 and no candidate ID. This was a controlled browser/database acceptance, separate from the deployed ARIA service.

Two scripted passive responses exercised the generated review and its dependent challenge. The review exposed missing session-state evidence and the challenge retained that uncertainty. Replaying the completed batch made zero additional mock calls. A human disposition was persisted through the visible browser. This establishes workflow behavior. It does not measure independently assessed decision quality. Concurrent duplicate capture delivery produced one candidate and one initial review task.

| Engineering-authored frozen cohort | Precision | Recall | False-positive rate | False-negative rate | Abstentions |
| --- | --- | --- | --- | --- | --- |
| Previous 13-pair cohort | 2/2 | 2/2 | 0/11 | 0/2 | 7/13 |
| Previous queryless eligibility on the new 20-pair cohort | 2/2 | 2/3 | 0/17 | 1/3 | 13/20 |
| Context-aware comparison on the new 20-pair cohort | 3/3 | 3/3 | 0/17 | 0/3 | 6/20 |

The new cohort counted ambiguous and incomparable results as abstentions. Both captures normalized in 18/20 pairs versus 11/20 with the previous eligibility restriction. Six distinct query differences and three differing captured authentication contexts were excluded from candidate review. The old eligibility comparison is a replay of its documented query filter over the new fixtures. No independently authored holdout was available. These rates are descriptive for this cohort.

The application-restart and post-commit PostgreSQL checks used the durable ledger. The earlier PostgreSQL server-restart result remains separate. This phase made zero actual provider requests, ran zero native tools, spent $0.00, and left the blocked goal and live configuration intact.

The final disposable fixture measured 46.7 ms for the first catalog write and 118.9 ms wall time for two competing catalog writes, including one candidate commit and injected response loss. The candidate adds one index update and two ledger events beyond the evidence event. The timings are single fixture samples and do not isolate incremental latency or establish throughput. All 1,034 offline tests passed in 52.981 seconds. The staged production build and frontend contract checks passed.

For visible reproduction, build Mission Control with `npm --prefix web/mission-control run build -- --outDir /tmp/aria-context-http-assets`. Set `ARIA_CONFLICT_BROWSER_ASSETS` to that directory, set `ARIA_CONFLICT_BROWSER_PASSWORD` to a fresh fixture-only password, and use the disposable integration environment and artifact path described above. Run `.venv/bin/python -m unittest integration.test_evidence_reevaluation_postgres.EvidenceReevaluationPostgres.test_automatic_candidate_is_atomic_and_recovers -v`. The final run took 17.885 seconds and retained the database readback, screenshot, browser results and test log in `.local-lab/evidence-postgres/aria-evidence-2d1a4355fdb7/`.
