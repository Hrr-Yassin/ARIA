# ARIA Engineering Guide for Coding Agents

ARIA is a Python 3.11 security assessment application for authorized environments. Its FastAPI backend and browser workspace help security engineers understand mission context, organize evidence, revise hypotheses, and reach verifiable conclusions under human control. Describe feature maturity using the current implementation and recorded validation. [Project guide](docs/ARIA-GUIDE.md) · [Architecture and engineering guide](docs/ARIA-DEVELOPER.md)

## Deliver a working change

1. **Define the outcome.** Identify what should improve for the user, the behavior they should observe, and the constraints the change must preserve. Use the current request to choose the work. Consult [Goals](GOALS.md) and [Plans](PLANS.md) for project context.
2. **Trace the existing path.** Inspect the working tree and preserve other changes. Follow the normal entry point through the UI, API, policy, and storage layers that the request touches. Find the existing contract and the place that owns the behavior.
3. **Implement a complete increment.** Make the smallest coherent improvement that works through the normal entry point. Reuse existing services, validation, and data models. Include any required caller, persistence, or UI updates so the feature is usable. Keep existing data readable and account for retries, concurrency, and partial failure where they apply.
4. **Verify and iterate.** Exercise the changed behavior with a focused check. Use failures to locate a specific cause, then fix it and rerun the affected check. Expand to broader regressions when the change crosses shared boundaries. Carry out any remaining in-scope implementation or verification before handing back.
5. **Close with the result.** Explain what users can now do, which checks ran, and any remaining limitation. Record migration, configuration, or operational impact when the change has one.

## Work in the right layer

- `web/` owns the browser experience. `api/` owns request contracts, authentication, and administrative entry points.
- `agents/` owns specialist analysis. `orchestrator/` owns workflow and shared policy. `llm/` owns provider adapters and usage accounting.
- `memory/` owns durable records and evidence processing. `migrations/` owns schema revisions. `security/` and `config/` own security helpers and settings.
- `worker/` owns isolated jobs. Capabilities depend on the deployed profile and policy. `tests/` contains offline regressions and `integration/` contains service acceptance checks.

Follow the surrounding code. Use four-space Python indentation, `snake_case` for modules and functions, and `PascalCase` for classes. Annotate public interfaces and keep asynchronous service paths asynchronous. Update `requirements.in` and regenerate the hash lock when dependencies change.

## Preserve the project boundaries

Use isolated environments within the authorized engagement scope. Preserve ownership, scope, shared authorization, evidence redaction, and model-budget checks. Review the policy and worker contracts before changing those paths. Keep `.env`, credentials, and generated evidence out of version control. Treat pending, unavailable, and confirmed outcomes as distinct states. Reconcile unknown results before retrying.

## Develop and validate locally

Run commands from the repository root with the Python 3.11 virtual environment active.

- Run `bash setup.sh` to create the environment and install the hash-locked dependencies.
- Run `python -m alembic upgrade head` for a new database. Check the backup and adoption procedure before migrating existing data. Run `python -m api.bootstrap_admin` to create a local administrator.
- Serve the API locally with `python -m uvicorn api.main:app --host 127.0.0.1 --port 7000 --workers 1`. One process is required for process-local investigation state.
- Use `unittest`, existing `OfflineCase` helpers, and mocked providers and workers. Name Python test files `test_*.py` and methods `test_*`. Add coverage when a changed contract or regression would otherwise go unchecked. Offline tests block network access. Use disposable PostgreSQL and Redis for service acceptance.
- Run `python -m unittest discover -s tests -t . -q` for the offline regression suite and `node tests/frontend_contracts.cjs` for frontend contracts. Run `git diff --check` before handoff.

Use descriptive, imperative commit subjects. A pull request should explain the problem, the resulting behavior, validation, and configuration or migration impact. Include screenshots for visible UI changes and link relevant issues.
