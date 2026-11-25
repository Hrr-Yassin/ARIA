# Next-phase engineering results

Partial delivery on branch `autonoms_pentesters`, baseline `6f9e1c1`. This run covered repository inspection and a read-only accounting presentation change.

## Implementation and validation

Mission Control's expanded budget panel now labels the available cost capacity as reservation headroom and the recorded cost estimate as a subtotal. The unknown-use and unknown-cost fields explicitly count calls. The backend increments the subtotal with known reported amounts and can also add an owner settlement. The panel makes no claim that this subtotal equals the provider invoice.

Run from the repository root.

- `npm --prefix web/mission-control run check` passed.
- `node tests/frontend_contracts.cjs` passed.
- `node tests/team_budget_button.cjs` passed.
- `.venv/bin/python -m unittest tests.test_engagement_budget tests.test_mission_control -q` passed all 48 tests.
- `.venv/bin/python -m unittest discover -s tests -t . -q` passed all 1,028 tests in 53.404 seconds after a fixture correction. The initial run timed out in `test_internal_api_runs_overlapping_reviews_then_releases_dependencies`. Its mock provider rejected the current saved-evidence prompt because the test expected older wording. Updating the assertion to check the current prohibition on commands and target actions restored both the isolated test and the full suite. Production review behavior was untouched.
- `git diff --check` passed.

Visible, sandboxed Chromium 156.0.8078.4 passed all 41 scenarios in the existing loopback FastAPI suite with zero uncaught browser errors. The Analytics scenario now asserts that the staged production bundle renders $0.96 of reservation headroom, a $0.027 recorded estimate subtotal, and one call in each unknown count from the synthetic accounting response. Deployed UI acceptance remains unverified. Reproduce from the repository root using a temporary staging directory.

```sh
stage=$(mktemp -d /tmp/aria-mission-budget.XXXXXX)
npm --prefix web/mission-control run build -- --outDir "$stage/assets"
.venv/bin/python -m integration.artex_browser --existing-suite --assets "$stage/assets" --output "$stage/results"
```

## Retained operational evidence

The existing architecture uses an authorization journal for execution decisions, an isolated worker and receipt store for execution provenance, a durable team ledger for task and evidence attribution, and a model accounting ledger for budget admission and settlement. Mission Control reads those records. The [P5 report](p5-operational-acceptance.md) records an owner-approved Nmap run with a verified receipt and stored evidence. The retained specialist analysis attempts both returned HTTP 429. Those responses establish rate limiting at the request boundary, while the underlying provider restriction remains unconfirmed. The [implementation plan](../PLANS.md) also records a subsequent tariff rejection for an expired quote. Neither historical outcome was retested.

| Tool | Retained evidence | Fresh validation |
| --- | --- | --- |
| Katana | Typed contract and failed job, exit 137 at the deployed memory limit | None |
| Playwright | Typed contract and failed Chromium startup under the deployed sandbox policy | None |
| ZAP | Typed contract and version probe, with insufficient temporary storage recorded for the passive job | None |
| SQLmap | Typed contract and isolated job startup failure, with no completed execution | None |

The [implementation plan](../PLANS.md) contains the historical worker inventory and verification fixture results. This run did not query installation, active advertisement, engagement authorization or current readiness, and restored zero tools. It produced no fresh independent specialist outcome or false-positive measurement.

## This run

- The readable credential file was `.local-lab/login.txt`. The normal local API login returned HTTP 200 for `labadmin` with the administrator role, and the authenticated administrator route returned HTTP 200. The account key endpoint confirmed an active, decryptable OpenRouter credential whose record was below its local request cap. This check left provider-side quota, current model pricing and live budget admission unverified.
- All six live scenarios were unexecuted. There are no new participating agents, worker or provider receipts, evidence captures, execution timings, replans or interventions to report.
- Both saved active OpenRouter keys authenticated with HTTP 200 on the provider's read-only `GET /api/v1/key` endpoint. Both responses reported $1.999524166 remaining under the key limit. The two values cannot establish independent or additive balances. Model-specific availability, account credits, application budget admission and the cause of the historical 429s remain unverified.
- The two provider metadata requests issued no inference calls, consumed zero inference tokens and incurred **$0.00 USD** in inference charges. The full $2.00 mission ceiling remains unspent by this run.
- No deployment, worker, target, virtual machine, network, or account changes were made.
- The model-led autonomous penetration-testing workflow and its live acceptance remain outside this delivery. The completed work covers read-only accounting visibility and offline checks.
