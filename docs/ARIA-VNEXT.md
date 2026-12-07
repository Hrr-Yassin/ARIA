# ARIA vNext architecture and migration

Fedora hosts the Control Plane. FastAPI checks identity and mission ownership before using PostgreSQL, the durable authority for mission state. Application inference uses OpenRouter with owner credentials, sharing policy, a verified tariff, and the existing reservation ledger. Missing credentials, exhausted quotas, and provider failure stop the request. Secrets stay in their existing storage. Redis may accelerate existing reads and delivery. A cache or transport failure cannot authorize an action or verify a conclusion.

The intended Execution Plane remains the existing Kali VM. Missions created in Mission Workspace are marked review-only in durable session scope. The workspace analyzes retained records and displays advisory review decisions and worker health. A review decision records a human judgment about a retained-record task. Operational sessions created through existing Mission Control use separate command-bound approval, scope and policy checks. Historical worker receipts retain the scope of their original validation. Current capability advertisements establish worker reachability and reported inventory. New execution, cancellation, and receipt behavior require their own acceptance evidence.

The default sign-in opens Mission Workspace. One message saves a review brief and objective and prepares a local review plan. ARIA resolves an exact asset or engagement name against the owner's active, saved scope records. When multiple records match, it asks the operator to choose. The confirmation binds to the current revision and checks the selected record again. An associated asset appears in the World model with its saved source and revision. The review's execution scope remains empty.

Simple mode shows the conversation, primary objective, review progress, and evidence. Assisted adds the World model, Reasoning Graph, worker status, and blank mission creation. Expert adds the event log. Context and model settings are available before confirmation. The configured OpenRouter model and spending ceiling apply once the review starts. Model analysis still requires an explicit excerpt-sharing decision and an approved tariff and budget. A linked scope record can restrict sharing further.

In Assisted and Expert, **Check worker inventory** queries the existing authenticated Fedora registry. It shows worker reachability, adapter contract agreement, declared versions, and pinned-image availability. Opening the panel leaves the probe idle until the operator requests it. The result describes reported inventory and records runtime execution as unverified.

## Reuse

The mission uses the existing session identity and owner lock. The team ledger already stores versions of tasks, evidence, and reasoning. vNext uses that ledger for mission history and projects bounded mission-specific views of asset, reasoning, and evidence records. Existing research, report, evidence, and accounting routes keep their records. The existing Mission Control workspace continues to provide its retained-record panels.

Each workspace snapshot carries the cursor of the last committed cognition event it includes. The visible workspace checks for newer events through the owner-only event API every four seconds. It retries transient failures and requests events after the last confirmed cursor. The workspace defers refresh while an editor is in use and stops checking while the page is hidden. Event history comes from PostgreSQL and remains available across browser and application restarts.

Cognition writes use the mission's PostgreSQL row lock. A primary-key lookup resolves exact request replays before the revision check. A new write reads the latest cognition snapshot and fetches only cited catalog records when needed. The existing event identifiers, history and sequence remain compatible with earlier vNext records.

Mission Workspace creates the review-only session and its first event in one PostgreSQL transaction. The browser keeps the same request ID when retrying the same submission. A replay returns the original mission, and changing the submitted name under that request ID returns a conflict.

Conversation changes and newly catalogued evidence use the same event stream. An objective change retires its previous assessment and rebuilds the review plan. Pausing and resuming preserve the brief, asset reference, and model configuration. Cataloguing an observation displays its provenance in the conversation and retains the full source metadata in the Evidence graph. Verification continues to require a current source and the existing completion checks.

The retained-review planner binds each plan to the saved context and objective revisions, catalog references, and applicable source-integrity states. A digest or authenticated binding mismatch contradicts integrity. Verification is blocked when the source is absent or the keyring cannot open its seal. A human can prepare a revised plan that traces back to the previous identity and explains which sources changed. Decisions remain attached to their original task IDs. Free-form claims require independent verification and remain unconfirmed in this workspace.

The optional Fedora review worker schedules objective checks from the existing Check evidence control. PostgreSQL commits a typed request and its outbox row together. The API leases due rows and Celery delivers the job identifier through Redis. The Fedora worker reads the owned mission and verifies retained evidence using the same verifier as the synchronous API. It commits the result, the completion event, and outbox removal in one transaction. It does not invoke OpenRouter, use Kali, or contact a target. Redis stores no task result or evidence.

PostgreSQL releases the processing lock if the worker is interrupted. The outbox can retry after 30 seconds, up to eight delivery attempts. A failed delivery or lost Redis queue leaves the durable request eligible for recovery. Context and objective revisions supersede queued checks. Pause and cancellation close pending checks and keep the originating event. A queued check blocks mission completion until it settles.

A newly recorded conflict that cites an input, or a disposition change to a conflict on the current plan, can supersede the plan. The evidence transaction records that change in the cognition event feed, so a failed transaction leaves both the evidence and the plan at their previous revisions. The replacement plan lists the open conflicts and their retained observations. Approval of a comparison records the operator's decision and leaves comparison completion blocked while the conflict is open. Closing the conflict leaves independently unverified claims unconfirmed.

With the Fedora review queue enabled, a cited conflict also queues a deterministic plan revision in the evidence transaction. Further conflict updates committed before the worker obtains the mission lock are included in one rebuild. The resulting plan has new task identities and awaits fresh review decisions. The historical approvals remain attached to the superseded plan. Operators can prepare a replacement immediately from Review decisions, which retires the pending rebuild in the same transaction. The worker uses retained evidence and needs no model call.

An objective check also queues a revision when the integrity of a cited source changes. The check and its rebuild request commit together and share a correlation ID with the later settlement. The same behavior applies to inline and background checks. Workspace reads project current integrity from the saved records. A completed mission with changed integrity requires the owner to reopen it before requesting further checks.

New local plans use up to eight current hypotheses with supporting evidence cited by the plan. ARIA checks the latest research revision, mission scope, retained application model, catalog digests, and available source-integrity state. Review tasks link to the selected hypothesis revisions and show them as unconfirmed. The plan fingerprint binds this reasoning context, so a removed or revised hypothesis can make a decision stale. Objective checks can then queue a replacement plan. The provider consent flow continues to send the approved description or passage only.

In a review-only mission, changes to linked research also update the mission event feed directly. The research write, plan invalidation, and optional rebuild request share a PostgreSQL transaction. This covers new hypotheses, research transitions, application-model changes, and hypothesis revisions caused by conflicting retained observations. Unrelated changes leave the current plan in place. Completed missions retain their status until the owner reopens them, and replacement plans always require fresh review decisions.

An owner can complete a review-only mission once every objective and the approved review plan verify and model accounting has no unresolved request. Completion records the objective revisions, plan identity, and retained evidence references. A new conflict on the completed plan reopens the mission in the evidence transaction. If a later read detects invalid or unavailable evidence, the workspace shows that completion needs review and lets the owner reopen it. Completion and review decisions remain in the event history.

Conversation and the Reasoning Graph retain the latest contribution from each logical role on the mission's selected model. A result records its role, source context revision, and request ID. Rerunning a role replaces its current contribution. Changing context or objectives retires the current set while preserving the earlier event snapshots. Legacy snapshots with one contribution remain readable.

The Reasoning Graph links stated facts, open questions, and restrictions to the saved operator context. Excerpts link to the role analysis that identified them. Hypotheses link to their role analysis and any retained evidence they cite. A quoted statement or hypothesis remains unconfirmed, and an open question remains unresolved.

Mission Workspace accepts up to ten UTF-8 `.txt` or `.md` source documents per mission, with a limit of 32 KiB per document. Each is stored encrypted with its mission binding and content digest. Conversation shows an owner-only preview with credential redaction. Citing a document adds its provenance to the reasoning and evidence views.

Within a document, local search finds passages by words across the redacted source, including text beyond the initial preview. Search ignores case and accents and returns up to eight matches. The owner can cite a matching passage from the context editor. ARIA saves the document ID, position in the redacted view, and passage digest. It checks that binding when saving a new citation and whenever the cited text is reopened. The event ledger retains the reference and the encrypted source remains in private storage.

For analysis, the owner consents to send either the saved description or one current redacted passage. The consent dialog shows the exact text. ARIA rechecks the passage against the retained source at claim and budget admission. The request uses the mission's selected OpenRouter model and its existing tariff, privacy, and reservation rules. Passage analysis stores source offsets and remains unconfirmed. Other document text stays local.

Mission Settings shows the saved model, mission spending ceiling, and remaining requests, tokens, and spending. Owners can verify OpenRouter prices and then approve limits in a separate action. The approval binds to the mission's budget revision and the verified quote. A stale approval is refused when another decision changes the budget. Approving a budget leaves per-request sharing consent in place.

Source review highlights extracted quotes within the retained description or redacted passage. Description review checks the original consent digest and requires the result to match the current role and context revision. Passage review verifies the retained source and displays up to 320 characters of nearby redacted text on either side, available only to the mission owner. Quotes from a description enter the context editor as declared facts only when the owner selects them. Saving the context still requires an explicit revision. Review these quotes for surrounding negation, uncertainty, or attribution before adopting them.

Description analyses can prefill a context editor for human review. Saving the editor commits an operator-authored context revision. Saved success criteria can then prefill a new objective. A separate review-plan decision binds to the resulting mission revision and retained evidence. Configuration and tariff approval remain separate admission checks.

In a conversation review, the owner can open the analyzed brief, choose a quoted objective and optional criteria, and apply them in one revision. ARIA checks the selected quotes against the original consented brief, retains authored criteria, and prepares a fresh plan with pending decisions. The objective and criteria link to the archived source through the Reasoning Graph. Applying a quote uses the saved result and requires no new model request.

## Architecture comparison

| Dimension | ARIA vNext review workspace | ARTEX documentation |
| --- | --- | --- |
| Orchestration | Typed PostgreSQL events for context, objectives, local planning, review and lifecycle. Celery can deliver retained-evidence checks and conflict-driven plan revisions from a PostgreSQL outbox. | Graph updates drive planner and task progression. |
| Durable state and memory | Owner-bound event history with Asset, Reasoning and Evidence projections. | PostgreSQL stores shared asset and per-task exploration graphs linked by anchors. |
| Evidence provenance | Retained catalog records reference saved artifacts, digests and integrity checks. | Traffic and findings can be linked to preserved requests and responses. |
| Context management | Three constrained logical roles share one OpenRouter model. Each request has explicit consent for one source. Extraction validates quoted fragments. | Planner context draws on graph summaries and task history. Multiple model profiles may be configured. |
| Recovery | Revision checks, duplicate request reconciliation, durable lifecycle state and browser catch-up from the committed cursor. | Task state and usage persist. The documentation describes restoration of budget accounting and operator resume. |
| Human control and interface | Conversation leads to technical panels, advisory review and a separate operational approval system. | A task-oriented interface documents graph, traffic, findings and human approval views. |
| Resource efficiency | The disposable harness measures local CPU, memory, latency and model accounting. | The documentation exposes concurrency and budget controls. |

The comparison uses ARTEX's published design and ARIA's own fixture scope. A matched run would be required to compare effectiveness, resource consumption or usability. ARTEX publishes under AGPL-3.0. ARIA reused no ARTEX implementation code or assets. [ARTEX README and license](https://github.com/BaaRai/ARTEX)

## Reproduce the fixture acceptance

Run the browser build and acceptance from the project root. The runner uses a cached PostgreSQL 16.6 container on a disposable loopback port, a synthetic saved archive, and a sandboxed Chromium window. It records the API build and bundle hash, checks schema round trips, and uses scripted provider responses for accounting validation. The database dump and restored copy stay inside the disposable container. A fresh application process checks restored owner records, authorization, and sealed evidence with the fixture keyring.

```bash
npm --prefix web/mission-control run build -- --outDir ../../.local-lab/aria-vnext/acceptance-build
.venv/bin/python -m integration.vnext_acceptance --queue --headed --assets .local-lab/aria-vnext/acceptance-build --output .local-lab/aria-vnext/new-acceptance
```

The context cases cover an English brief shared across all three roles, French scope ambiguity, and text pasted from a document. Another response attempts to inject a verified field, and a capped request is rejected before contacting the mock. The saved evidence case changes one retained capture's metadata after an accepted integrity check. Browser checks use the live loopback API, reload persisted views, inspect linked evidence, and record page errors and local timings. These fixtures test the stated contracts. Model-quality scores, a model-only comparison, and an ARTEX benchmark require independent outputs on the same cases and an approved evaluation budget.

The `--queue` run needs the cached Redis 7.4.1 image. It starts a disposable broker with no persistence and a dedicated Celery worker. It restarts Redis after committing a delivery, verifies recovery from the PostgreSQL outbox, and replays the broker message. It also terminates the fixture worker process while PostgreSQL shows its evidence read blocked, then verifies the replacement child commits the result once. The fixture advances the database lease to avoid waiting for each production retry interval. The headed browser check uses the production relay and confirms the saved result after reload.

The same fixture catalogs two synthetic retained observations that disagree. It checks transaction rollback, denial of a stale review decision, coalescing of conflict revisions, and duplicate worker delivery. Chromium inspects the rebuilt plan and confirms that its review still awaits a decision after reload.

The integrity fixture changes a saved capture's metadata and queues an objective check. It verifies the replacement plan calls for a source-integrity review. After restoring the original metadata, an inline check queues another revision that reflects the restored source. Chromium shows the saved change in the plan history. A separate completed mission verifies the explicit reopening requirement.

The research fixture verifies that a failed write leaves neither a mission event nor a rebuild request. Replaying a successful write records one plan invalidation. A signed-in Chromium workspace receives the event while another client saves the research. The resulting review plan uses the latest eligible hypothesis revision.

## Mission-understanding benchmark

The versioned corpus has six English and six French briefs covering conflicting observations, uncertain permission, superseded scope, quoted instructions, negation, and incomplete objectives. Each label names one expected meaning with one or more acceptable verbatim quotes. A case passes when all labels land in their expected fields and the language and clarification codes match. Reports include field-level precision and recall, scope ambiguity, unavailable answers, and the application's separate authorization requirement.

```bash
.venv/bin/python -m evaluation.mission_understanding --output .local-lab/aria-vnext/mission-understanding-controls.json
```

The default run checks classification scoring, strict decoding, source grounding, and passage-offset reconstruction using labeled responses and deliberate counterexamples. The disposable service run replays those cases through the consent gate and pinned OpenRouter transport fixture. Separately, the live prompt comparison records responses from both arms on matched bilingual excerpts. [Live measurements and limits](../PROGRESS-VNEXT.md#success-criteria-and-scope-classification-on-2026-12-04)

To score independent paired runs, pass `--recordings PATH` to the same command. The export declares `fixture_sha256`, one concrete `model`, a common `endpoint`, `temperature`, `max_tokens`, and two `arms` named `model_only` and `aria`. Each arm maps every corpus case ID to its `role`, `excerpt_sha256`, and raw JSON response string. Use a null response for unavailable cases. Match endpoint, decoding settings, shared excerpts, and allowed information across the two runs. The report validates pairing and identifies the responses as supplied. It makes zero provider calls.

Repeat `--recordings PATH` for a consistency report. The scorer checks the declared settings and excerpt hashes across all exports, then lists cases matched on every, some, or no runs. Keep the prompt revision and any provider options in the run record so readers can verify that the exports represent repetitions of the same experiment.

## Measured acceptance and coverage

The measurements come from the retained-source acceptance run and its recorded build. [Build and results](../PROGRESS-VNEXT.md#retained-source-review-on-2026-12-04)

| Area | Observed result | Remaining coverage |
| --- | --- | --- |
| Context understanding | The scripted fixture matched 12/12. The retained prompt matched 6/12 and 3/12 on two live runs of the original corpus, versus 0/12 in both model-only runs. ARIA scored 6/6 on a small new set versus 0/6 for the same model alone. | The original corpus remains below the 90% target, and the rerun shows variability. The new set uses six engineering-authored briefs. |
| Reasoning | Changed source integrity superseded a plan. Unverified claims stayed unconfirmed and an eligible evidence-linked hypothesis returned after source repair. | Adaptive planning was exercised on retained evidence reviews. |
| Orchestration | Redis message loss and Celery child termination recovered from PostgreSQL. A broker replay produced one task settlement. | General operational scheduling and the 95% recovery target need a broader scenario set. |
| Memory | All three graph views persisted through restart. Isolated restoration reproduced the fixture's owner snapshot, history, graphs and capture. | Graph scale and deployed restore are unmeasured. |
| Evidence accuracy | A retained sealed source supported verified completion. An integrity change contradicted the check. No verified state was accepted from scripted model output. | The verification fixtures cover retained artifacts and their integrity, with human review for free-form claims. |
| Human control | The direct operational request from the review-only mission was denied. A stale review decision and foreign reads and writes were denied. | Full operational admission across the deployed worker remains unverified. |
| Reliability | Schema round trip, fresh process readback, isolated backup restore and evidence-key rotation checks passed. The provider cap rejected a new request before transport. Both outbox downgrade guards preserved pending work. | A full 1,415-test run had 51 legacy approval-wait timeouts and one migration assertion failure. The migration assertion and three outage cases passed targeted rechecks. |
| Execution integration | Earlier authenticated Kali metadata verified the worker protocol and advertised registry digest. | Live approved job dispatch, runtime isolation, cancellation and fresh receipts remain unverified. |
| User experience | All 30 headed Chromium checks passed with zero page errors, including source inspection, decisions, refresh and reconnection. | Conformity is measured for the exercised controls. |
| Resource efficiency | 285 cognition API samples measured 36.36 ms median and 122.01 ms p95. Chromium used about 1.21 GiB summed RSS. The disposable database grew by 736 KiB. Actual API spend was $0. | These are disposable-fixture samples. Live provider latency and per-job Kali resource use remain unmeasured. |

## Provider migration

The application keeps historical credential records and model attempts readable. Existing Groq and Gemini keys appear as retired in settings. Only OpenRouter credentials can be added or activated. To approve a new budget, refresh the OpenRouter tariff for the configured model. Historical charges and reservations continue to count against that engagement's balance. No schema migration is needed for provider retirement.

An installation configured with `LLM_ROUTING=local` blocks legacy inference to preserve its original sharing choice. To enable that inference, set `LLM_ROUTING=cloud`, configure an OpenRouter credential and a concrete `OPENROUTER_MODEL`, then approve verified pricing. vNext extraction uses the model selected for the mission and separately requires consent to share the selected text. Existing historical adapters and archived standalone local benchmarks are outside the application's inference gateway.

## Migration and rollback

1. Record the deployed code, schema revision, and frontend build. Back up PostgreSQL and validate restoration to an isolated copy. Keep the existing evidence encryption keys available through the deployment's secret store so the restored application can verify retained captures.
2. On the restored copy, run `.venv/bin/python -m alembic upgrade 0008`. Verify owner isolation, existing evidence readback, and mission history persistence. Build the Mission Control bundle from the same revision and verify that FastAPI serves it.
3. Stop application writes and background workers before upgrading the deployed database. Start the matching application and bundle after the migration. Application startup requires the exact matching Alembic revision.
4. To reverse the schema change, let pending objective checks and plan revisions settle before stopping the review worker and application writes. Take a fresh backup containing the vNext records and verify `.venv/bin/python -m alembic downgrade 0005` on a restored copy. The downgrade verifies the outbox is empty, drops the outbox and cognition index, and preserves the mission history, configured-model marker, evidence, and accounting records.
5. Before reopening service after a downgrade, use an application build that enforces vNext's approval and model-admission rules on the downgraded schema. The previous application ignores those controls and can admit different models and operations. Keep service stopped if a compatible rollback build is unavailable.

The queue is disabled by default for existing installations. After migration, set `MISSION_REVIEW_QUEUE_ENABLED=true` for the API and the Fedora worker. Give both processes the deployment's PostgreSQL, Redis, and evidence keyring settings. Start a worker on the dedicated queue with one process.

```bash
.venv/bin/python -m celery -A orchestrator.mission_review_queue:app worker \
  --queues aria.mission.review --concurrency=1 --without-gossip --without-mingle
```

Celery uses Redis as a broker and acknowledges checks after processing. The PostgreSQL outbox owns retries and result history. [Celery Redis transport](https://docs.celeryq.dev/en/stable/getting-started/backends-and-brokers/redis.html) · [Celery task settings](https://docs.celeryq.dev/en/stable/userguide/configuration.html)

[Project guide](ARIA-GUIDE.md) · [Progress and measured validation](../PROGRESS-VNEXT.md)
