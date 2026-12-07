# ARIA Guide for AI Developers

Read this before changing ARIA. The project supports evidence-driven cybersecurity investigation and reasoning under human control. The vNext architecture connects the conversation, objectives, evidence, and durable event history. [vNext architecture and migration](ARIA-VNEXT.md) Keep the user's objective, the application's authority, and the strength of the evidence visible throughout the change. [Repository instructions](../AGENTS.md) · [Project guide](ARIA-GUIDE.md)

## Awareness

Inspect `git status --short` and the current source before editing. Historical checkpoints describe specific builds, fixtures, and lab environments. Locate the feature's normal entry point, its owner check, its state store, and the tests that exercise the behavior. Preserve the user's edits.

| Area | Start here |
| --- | --- |
| Interface | FastAPI serves Mission Control. The TypeScript store owns session selection and source state. The browser presents server records and uses live events to trigger reconciliation. [UI store](../web/mission-control/src/store.ts) · [Mission API](../api/routers/mission.py) |
| Workflow and coordination | The orchestrator manages bounded objectives, durable handoffs, and campaign state. Specialists return attributed results and cite evidence. Review-only coding and other analysis roles produce artifacts for inspection. [Team coordinator](../orchestrator/team_coordinator.py) · [Campaign supervisor](../orchestrator/campaign_supervisor.py) · [Result contract](../agents/result_contract.py) |
| Evidence and reports | PostgreSQL owns durable records. Saved traffic, research, verification, and reports have distinct lifecycles. Raw evidence can contain secrets, so use the bounded public projection. [Traffic store](../memory/traffic_observations.py) · [Verification](../memory/finding_verification.py) · [Reports](../memory/professional_reports.py) |
| Policy and worker | The server owns the engagement profile, scope, and approval. The isolated worker independently enforces job policy. A registry entry describes a capability. Availability comes from the configured worker and current policy. [Profiles](../memory/engagement_profiles.py) · [Authorization](../memory/execution_authorization.py) · [Job ledger](../memory/worker_jobs.py) |
| Models and budget | Sharing policies constrain the prompt. Admission reserves usage before inference. Measured usage, conservative reservations, and unknown outcomes each have distinct accounting. [Provider pool](../llm/pool_manager.py) · [Accounting](../llm/engagement_budget.py) |

## Consciousness

Ask what ARIA knows, who can act on it, and what is still unresolved.

- **Preserve provenance.** Distinguish an observation, a hypothesis, a supported finding, and a signed report. Check that every citation resolves to evidence available to that review. Keep contradictory or missing observations visible. Verification and reportability depend on supported controls, current revisions, and the recorded human decision.
- **Read all three levels of completion.** First check whether recorded receipts satisfy the observation goal. Then check whether the bounded run has completed its review. Finally check the durable engagement task ledger. A finished run can leave work pending. Missing completion evidence or an unavailable ledger blocks a completion claim. [Mission projection](../orchestrator/mission_status.py)
- **Treat UI status as evidence.** Preserve unknown, unavailable, stale, empty, and denied states. Bind records and cursors to the selected engagement. Refresh from authoritative reads after stream gaps or reconnect. Use existing design tokens, keyboard focus, and textual status labels. [UI sources](../web/mission-control/src/)
- **Read validation in context.** Offline fixtures test behavior and containment. Disposable PostgreSQL tests cover persistence and recovery. Browser runs cover the named interface paths on the tested build. Live receipts establish the bounded operation they describe. Model quality requires attributable outputs and denominators. Independent capability comparisons require independent reviewers.

## Mindfulness

- **Preserve authorization.** Use existing owner and session checks, reviewed scope and exclusions, profile restrictions, and dispatch-time checks. A scope revision can change eligibility after approval. Keep decisions bound to the recorded action and enforce consumption and expiry.
- **Protect data and accounting.** Keep `.env`, credentials, raw captures, and generated lab evidence out of commits. Use redacted projections and apply the stricter model-sharing rule. Preserve budgets and counters. An uncertain model charge goes through the recorded reconciliation path.
- **Recover from durable state.** Keep job, run, task, and review identifiers separate. Reconcile receipts, use idempotent delivery, and fence stale writes. A cancellation request stays pending until acknowledged. An unknown outcome requires reconciliation before retry. [Checkpoint store](../memory/autonomous_runs.py) · [Review journal](../memory/investigation_reviews.py)
- **Keep edits reviewable.** Use the existing typed contracts. Check ownership, stale revisions, cancellation, duplicate delivery, and storage failure when the change touches those paths. State the observed result and the remaining gaps.

## Database and validation

Run development commands from the repository root with the Python 3.11 virtual environment. Run one API process because parts of investigation state are process-local. Alembic owns the schema. Use a new database or a disposable restored copy for migration checks. For legacy adoption, pause writes, verify a backup by restoring it separately, and run the adoption check against that copy before upgrading. [Adoption command](../api/adopt_schema.py) · [Versioned migrations](../migrations/versions/)

```bash
DEBUG=false .venv/bin/python -B -m unittest discover -s tests -t . -q
node tests/frontend_contracts.cjs
git diff --check
```

The offline suite mocks providers and workers and blocks outbound network access. Use disposable PostgreSQL and Redis for service acceptance, with dedicated database and cache settings. Keep fixture, visible browser, live, and endurance results scoped to the tested revision and environment. [CI jobs](../.github/workflows/ci.yml) · [Plans and acceptance criteria](../PLANS.md) · [Progress and limitations](../PROGRESS.md)

## Project baseline

| Workstream | Recorded position |
| --- | --- |
| Product | Engineering baseline, policy review, durable team tasks, bounded mapping and specialists, saved-evidence verification, and reviewed reports have scoped implementation evidence. The program comparison and supervised pilot have partial acceptance. |
| Interface | Mission Control adds evidence and asset graphs, traffic inspection, task history, operational states, and budget visibility. The checked-out source, built bundle, and deployed service can differ. |
| Intelligence | Frozen software and model evaluation cohorts exist. Keep scripted responses, real inference, independent comparison, and scoring coverage separate. The November 23 live model attempts were rate-limited. |
| Reliability | Recovery, isolation, accounting, and synthetic endurance have bounded evidence. The accepted four-hour data, owner-deferred eight-hour test, and unverified five-day operational schedule are separate. |

The retired documentation and route and button inventories are in Git revision `a7203e84e963e1a77c0dc2e355f0cb737d134acb`. The reliability audit needs that commit locally to verify historical document hashes. Use the project ledgers to trace claims to their source, fixture, and run identifiers. [Goals](../GOALS.md) · [Plans](../PLANS.md) · [Progress](../PROGRESS.md)
