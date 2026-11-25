# C08 accounting rollout for owner approval

The running Fedora user service `aria.service` reported backend build `af5b32ca9401ad15`, PID 43907, and ready PostgreSQL and Redis checks on November 23, 2026. The staged rollback reproduces the running backend fingerprint, the complete OpenAPI response, and the served Mission Control bundle. The candidate reports backend build `8cb061931b8bc3a8` in an isolated Uvicorn process launched from the installed checkout's working directory. [Contract comparison](../../.local-lab/c08-accounting-rollout-SQWTI9/api-contract-validation.json) · [Launch rehearsal](../../.local-lab/c08-accounting-rollout-SQWTI9/uvicorn-stage.json)

The deployment approval identifies manifest SHA-256 `54f69b5abb2b661eb20ab49bb91c5b8dcd2558e479c71a6d1388e751711e295d`. The manifest pins the release and rollback file hashes, the accounting patch, and both proposed systemd overrides. [Manifest summary](../../.local-lab/c08-accounting-rollout-SQWTI9/manifest-summary.json) · [Exact patch](../../.local-lab/c08-accounting-rollout-SQWTI9/accounting-only.patch)

## Files and expected behavior

| Files | Effect |
| --- | --- |
| `api/routers/team.py` | Adds owner-bound, bearer-authenticated reconciliation and resume POSTs. The C08 action uses `method: reserved`. |
| `llm/engagement_budget.py` | Settles each missing dimension once under the engagement lock. Preserves the original attempt, reservation, missing actuals and audit identity. Validates the full accounting history before releasing an unknown-usage stop. |
| `llm/openrouter_client.py`, `llm/pool_manager.py`, `llm/planner_errors.py`, `llm/provider_tariffs.py` | Binds future receipt reads to the original OpenRouter generation and saved key, records bounded 429 diagnostics and rejects invalid tariff records. C08 lacks a generation ID and its conservative settlement uses no provider request. |
| `api/routers/mission.py`, `web/mission-control/src/analytics.ts`, `panels.ts`, `views.ts` | Projects the settlement basis in the existing accounting API and displays reservations, provider usage, and owner estimates independently. The original C08 rate-limited result stays visible. The built assets are included in the release. |

The live configuration change is one new user-systemd override, `aria.service.d/zzzz-c08-accounting.conf`. It adds Uvicorn `--app-dir` to point to the staged release. The current working directory, venv, loopback listener, worker count, shutdown timeout and application settings are preserved. PostgreSQL stays on Alembic `0005`. The release uses the existing ledger and audit tables, so the rollout requires no schema migration or dependency install.

The staged release passed 70 focused regressions and three disposable PostgreSQL tests, including visible sandboxed Chromium. The HTTP and SQL tests covered owner-only access, one audit row under concurrent submissions, HTTP 409 on the duplicate, interruption before commit, and recovery in a new process. Browser acceptance confirmed that an owner estimate leaves provider billing displayed as unknown. [Focused results](../../.local-lab/c08-accounting-rollout-SQWTI9/validation-results/focused.log) · [PostgreSQL and FastAPI](../../.local-lab/c08-accounting-rollout-SQWTI9/validation-results/postgres/conservative-settlement-contract.json) · [Browser results](../../.local-lab/c08-accounting-rollout-SQWTI9/validation-results/postgres/accounting-browser.json)

## Commands after deployment approval

Restart during the approved window once active investigations, scheduled campaigns, in-flight accounting reservations and worker jobs are quiescent. The expected current service reports `af5b32ca9401ad15`. A different live build or a failed artifact check requires a fresh baseline comparison before restarting.

```bash
set -euo pipefail
aria_rollout_dir=/home/hryassin/PFA/pentest-ai-v10/.local-lab/c08-accounting-rollout-SQWTI9
aria_override="$HOME/.config/systemd/user/aria.service.d/zzzz-c08-accounting.conf"
cd "$aria_rollout_dir"
test "$(sha256sum deployment.sha256 | cut -d ' ' -f 1)" = \
  54f69b5abb2b661eb20ab49bb91c5b8dcd2558e479c71a6d1388e751711e295d
sha256sum --strict --quiet -c deployment.sha256
sha256sum --strict --quiet -c rollback-files.sha256
sha256sum --strict --quiet -c release-files.sha256
test ! -e "$aria_override"
test ! -L "$aria_override"
systemctl --user is-active --quiet aria.service
systemctl --user is-active --quiet aria-lab-dependencies.service
curl --noproxy '*' -fsS --max-time 5 -D - -o /dev/null http://127.0.0.1:7000/api/ready |
  tr -d '\r' | rg -iq '^x-aria-build: af5b32ca9401ad15$'
install -m 0644 release.conf "$aria_override"
systemctl --user daemon-reload
systemctl --user restart aria.service
```

Verify the new invocation and dependency service state. Once ready, the service must return the expected API fingerprint, routes, and browser asset hash. The still-blocked C08 ledger is checked through the owner budget read before any settlement request.

```bash
set -euo pipefail
systemctl --user show aria.service -p ActiveState -p MainPID -p InvocationID -p NRestarts
systemctl --user is-active --quiet aria-lab-dependencies.service
curl --noproxy '*' -fsS --max-time 5 --retry 15 --retry-delay 1 --retry-connrefused --retry-max-time 25 \
  http://127.0.0.1:7000/api/ready |
  jq -e '.status == "ready" and .database and .cache'
curl --noproxy '*' -fsS --max-time 5 -D - -o /dev/null http://127.0.0.1:7000/api/health |
  tr -d '\r' | rg -iq '^x-aria-build: 8cb061931b8bc3a8$'
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:7000/openapi.json |
  jq -e '.paths["/api/team/{session_id}/model-budget/reconcile"].post != null and
    .paths["/api/team/{session_id}/model-budget/resume"].post != null and
    (.components.schemas.ModelAttempt.properties | has("reconciliation"))'
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:7000/static/mission/index.html |
  sha256sum | rg -q '^c60b0068753cdf1575decdeedb2c68c5bfeae3e0fbed555e081bba182ab3b63e '
```

## Rollback and recovery

If the rollout fails readiness, contract or asset verification, apply the pinned rollback override during the same maintenance window. Removing the override would make a restart import the current edited checkout. The rollback instead loads the reconstructed running baseline and its preserved assets.

```bash
set -euo pipefail
aria_rollout_dir=/home/hryassin/PFA/pentest-ai-v10/.local-lab/c08-accounting-rollout-SQWTI9
aria_override="$HOME/.config/systemd/user/aria.service.d/zzzz-c08-accounting.conf"
cd "$aria_rollout_dir"
sha256sum --strict --quiet -c deployment.sha256
sha256sum --strict --quiet -c rollback-files.sha256
cmp -s release.conf "$aria_override"
install -m 0644 rollback.conf "$aria_override"
systemctl --user daemon-reload
systemctl --user restart aria.service
curl --noproxy '*' -fsS --max-time 5 --retry 15 --retry-delay 1 --retry-connrefused --retry-max-time 25 \
  -D - -o /dev/null http://127.0.0.1:7000/api/ready |
  tr -d '\r' | rg -iq '^x-aria-build: af5b32ca9401ad15$'
curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:7000/static/mission/index.html |
  sha256sum | rg -q '^595e8ba58dc761ca2828792104098602332e8cae02e5813246d37265dd252aa4 '
```

Rollback changes application code and assets. Any committed ledger and audit rows survive. If a later owner-approved settlement has an interrupted response, use the owner-scoped attempt and audit readback to establish whether the commit occurred. The original approval covers one submission. Recovery issues go through the existing accounting workflow.

## Separate C08 approval and C12 gate

C08 still awaits a separate owner decision for the 10,797-token and $0.000315 estimate. After that approval, use the [exact owner action](openrouter-accounting-recovery.md#exact-owner-action) once and verify the attempt ID, one matching audit row, the $0.001505 estimate subtotal and $0.048495 reservation headroom under the $0.05 cap. Actual C08 tokens and billing remain unknown.

C12 remains gated. After settlement, refresh the existing account and quote, confirm the same `deepseek/deepseek-v4-flash` route `baidu/fp8`, and check the exact sanitized payload for admission using the existing runner. The local runner now enforces a hard 338-micro-USD ceiling independently of tariff changes. It also retains the 1,536 output-token limit, one-send limit and disabled fallback. The runner is outside the systemd release. HTTP 429 or missing usage ends the pilot with the observed accounting preserved.

As of this review the candidate is staged, the live build is the rollback baseline, and C08 has no new approval or settlement. C12 has yet to pass live admission. It has zero dispatched requests, no response or score, and $0.00 in new inference spend.
