# OpenRouter 429 trace and accounting recovery

## C08 failure classification

**Unknown.** ARIA made one admitted request to OpenRouter and recorded HTTP 429. The retained response has numeric code 429 and no usable rate-limit source, retry interval, quota headers, provider request ID or generation ID. The raw provider response was discarded. The saved record cannot establish whether OpenRouter applied the limit or relayed an upstream restriction. Neither a key restriction nor a routing or context error was established.

| Request field | Retained value |
| --- | --- |
| Application path | Saved-evidence correlation review through `LLMPoolManager` and `OpenRouterClient` |
| Provider endpoint | `POST https://openrouter.ai/api/v1/chat/completions` |
| Model and route | `deepseek/deepseek-v4-flash`, pinned to `baidu/fp8` |
| Routing | `only: ["baidu/fp8"]`, `require_parameters: true`, `allow_fallbacks: false`, approved per-token price ceilings |
| Output contract | JSON requested in the prompt and validated by ARIA. This saved-review path sent no `response_format` schema. The approved endpoint supports structured outputs. |
| Limits | Maximum output of 1,536 tokens. Application reservation of 10,797 tokens included input, framing, and output allowances. Actual token use was unreported. |
| Timing | 532.338 ms client-observed HTTP attempt, one send |
| Application identity | Attempt `77e963a4-2ce9-4818-bdcf-8102e3615016`, logical request `64ef242b-6867-4197-80a7-b670fe3e0810` |

The two application UUIDs are ledger identities. Neither is a provider generation ID. The older 429 capture retained numeric `Retry-After` values and bounded numeric quota headers. A null retry field cannot establish that the original response lacked an HTTP-date header. The current code accepts canonical HTTP-date and numeric retry values, as well as bounded upstream delay hints, as diagnostics. The single-send and no-fallback behavior is unchanged. [Original pilot artifact](../../.local-lab/real-saved-review-bCIrtr/pilot/result.json) · [OpenRouter routing parameters](https://openrouter.ai/docs/guides/routing/provider-selection) · [OpenRouter rate-limit sources](https://openrouter.ai/blog/llm-api-rate-limits/)

## Read-only provider checks

At the November 23 UTC readback, there was one active saved OpenRouter credential. Authenticated key metadata, account-visible model discovery and pinned endpoint metadata all returned HTTP 200. ARIA's key record had 29 of 30 request slots available. The provider key had a $2 limit and **$1.999524166** remaining. OpenRouter returned one visible budget and matching effective budget amounts. The metadata reported daily usage of zero. These are key and effective-budget indicators. They cannot reconcile a particular failed request or establish account-wide credits. The existing credential is not a management credential, and the credits endpoint was not called. [Readback](../../.local-lab/openrouter-429-7d0tdxh0/readback.json) · [OpenRouter key metadata](https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key) · [OpenRouter credits endpoint](https://openrouter.ai/docs/api/api-reference/credits/get-remaining-credits)

The authenticated catalog listed the pinned route as available and returned the approved rates **$0.01456 per million input tokens** and **$0.02912 per million output tokens**. It advertised a 1,048,576-token context and a 131,072-token completion maximum. The recorded request ceiling was well below the currently advertised limits, and there was no retained context-length or output-limit error. OpenRouter's public status page displayed All Systems Operational and marked Chat operational at the readback. Current service health and route availability cannot identify the source of the earlier limit. [OpenRouter status](https://status.openrouter.ai/) · [Status readback](../../.local-lab/openrouter-429-7d0tdxh0/service-status.json) · [Model pricing](https://openrouter.ai/deepseek/deepseek-v4-flash)

## Original reservation and admission

| Accounting category | C08 and engagement result |
| --- | --- |
| Confirmed C08 usage and cost | Unavailable. No authoritative per-request receipt or confirmed zero usage. |
| C08 reservation | 10,797 tokens and **$0.000315**, still held. The attempt is failed and unreconciled. No owner estimate was posted for C08. |
| Prior owner estimates | Two other attempts have full-reservation settlements totaling 40,844 tokens and $0.001190. The recorded engagement subtotal includes these estimates. They establish no confirmed C08 charge. |
| Current account lock | `unknown_usage`. C08 was the sole unresolved stopping attempt in the owner-scoped SQL history. |
| Existing approved cap and mathematical headroom | **$0.05** cap. Remaining 27 calls, 348,359 tokens and $0.048495. The lock still denies admission. |
| Receipt probe | HTTP 409 `model_provider_generation_missing` before any lookup. The ledger, budget approval and attempt rows matched before and after. |

No new paid pilot ran. Expenditure for this engineering cycle was **$0.00**, with zero inference requests. Expenditure for the original C08 attempt remains **unknown**. No change in aggregate key spend certifies a zero per-request bill. [Live recovery check](../../.local-lab/openrouter-429-7d0tdxh0/live-recovery-gate.json)

## Reconciliation code

The existing owner-only reconciliation endpoint now accepts a `provider_receipt` method in addition to its conservative reservation method. For new OpenRouter attempts, the reservation retains an internal binding to the original saved key record. The provider-backed method reads only the generation ID already recorded on the attempt, using that key. It verifies the returned generation ID, model, native token counts and exact billed decimal cost. A missing identifier prevents the network request. An unavailable receipt or a conflict with already reported values leaves the original attempt unresolved. The method runs provider reads outside the final locked transaction and revalidates the attempt binding before writing. [OpenRouter generation metadata](https://openrouter.ai/docs/api/api-reference/generations/get-generation)

An authenticated owner action is required for either settlement. Conservative settlement fills only the missing dimensions at their reserved values. It records estimates separately from confirmed values, and preserves the original report and request identity. Confirmed zero is represented by numeric zero from the verified receipt, with no estimate for that dimension. Reservations are retained in both modes. The existing aggregate counters can include owner-approved estimates. Per-attempt reconciliation records preserve the breakdown.

Settlement and its audit row commit together under the engagement lock. Concurrent or repeated submissions cannot book the same attempt twice. Recovery cross-checks the full attempt history against both unknown-usage and unknown-cost counters and keeps unresolved or in-flight attempts blocking. A later unknown response cannot downgrade an overrun stop. A verified receipt showing an overrun preserves the stronger stop. The owner-only resume endpoint checks the same conditions if accounting remains paused after another in-flight attempt finishes.

## Validation and owner decision

The source changes are local and were exercised on disposable PostgreSQL with mocked provider metadata. The original C08 has no provider generation ID. An authorized owner decision to accept the **$0.000315** full-reservation estimate would create an audited conservative settlement, with actual billing still unknown. No such decision was recorded in this cycle. No deployment, credential, tariff, or budget approval changed.

| Suite | Result |
| --- | --- |
| Focused Python regressions | 105 passed in 4.521 seconds |
| Full offline Python suite | 1,044 passed in 52.177 seconds |
| Disposable PostgreSQL 16.6 at Alembic `0005` | 2 passed in 7.231 seconds. Both SQL fixtures recorded exactly one committed settlement audit row. |

The disposable run retained the database version, suite log, verified-zero audit, and pre-commit interruption and recovery audit. [Database version](../../.local-lab/openrouter-429-7d0tdxh0/postgres-final/database.json) · [Test log](../../.local-lab/openrouter-429-7d0tdxh0/postgres-final/test.log) · [Concurrent verified-zero settlement](../../.local-lab/openrouter-429-7d0tdxh0/postgres-final/verified-zero.json) · [Process interruption and recovery](../../.local-lab/openrouter-429-7d0tdxh0/postgres-final/interrupted-settlement.json)

To reproduce the targeted regressions from the repository root:

```sh
.venv/bin/python -m unittest tests.test_engagement_budget tests.test_openrouter_transport \
  tests.test_provider_tariffs tests.test_team_tasks tests.test_mission_control -q
.venv/bin/python -m unittest discover -s tests -t . -q
```

Provision a fresh loopback-bound database using the [disposable integration setup](../p2-status.md). With a `DATABASE_URL` ending in `_test` and disposable application secrets, run:

```sh
ARIA_INTEGRATION=1 .venv/bin/python -m unittest integration.test_accounting_reconciliation_postgres -v
```

Set `ARIA_RECONCILIATION_SQL_DIR` to an empty local directory to retain the fixture audit rows and before/after state. The integration test flushes an owner settlement and exits before commit, checks rollback, then starts a fresh application process to recover. Its separate concurrent test submits the same verified-zero receipt twice and checks the retained audit and duplicate response handling. Provider inference, worker and target calls are absent from both tests.

## Owner settlement and single-case pilot checkpoint

The November 23 authenticated budget read still shows C08 as the outstanding unknown-use attempt. The running service's OpenAPI contract exposes the budget read and omits both settlement and resume. The tested source changes need an approved API rollout and a rebuilt Mission Control bundle for live use. The accounting records use the existing schema at Alembic `0005`. No live owner settlement, budget write, rollout, credential change, or route change occurred. No live approval reference exists for the C08 estimate. [Live budget read](../../.local-lab/accounting-benchmark-1DLPCL/live-before.json) · [Running API contract](../../.local-lab/accounting-benchmark-1DLPCL/live-contract.json)

### Exact owner action

After the API rollout and explicit owner approval, the existing engagement owner authenticates with bearer authorization and posts to `/api/team/c5486358-599b-4c07-89f3-f590096a3c80/model-budget/reconcile`:

```json
{
  "attempt_id": "77e963a4-2ce9-4818-bdcf-8102e3615016",
  "method": "reserved",
  "reason": "I approve settling C08 at its full reservation of 10,797 tokens and $0.000315. Actual OpenRouter usage and billing are unknown."
}
```

The audit stores the authenticated actor, original attempt ID, decision, reason, and amounts in one transaction. The estimate preserves the original request, provider response and any stored key binding. The historic C08 attempt predates the internal key binding, so the estimate uses no provider credential and leaves that field absent. Record the resulting audit reference with the owner decision.

| Ledger field | Observed live | Projected after this owner action |
| --- | --- | --- |
| Approved engagement cap | $0.050000 | $0.050000 |
| Total reservations | 3 calls, 51,641 tokens, $0.001505 | 3 calls, 51,641 tokens, $0.001505 |
| Remaining reservation headroom | 27 calls, 348,359 tokens, $0.048495 | 27 calls, 348,359 tokens, $0.048495 |
| Conservative estimates | 40,844 tokens and $0.001190 across two attempts | 51,641 tokens and $0.001505 across three attempts |
| C08 actual provider tokens and cost | Unknown | Unknown |
| Admission | Blocked by `unknown_usage` | The stop clears if the other records remain as observed. The exact request still needs admission. |

### FastAPI and Mission Control acceptance

The Mission Control accounting projection now displays original response measurements, an owner estimate, and a verified receipt with separate fields. Historical owner settlements remain visible. The API excludes key IDs and settlement free text from the Mission Control projection. Passing disposable tests covered bearer enforcement, a foreign administrator receiving HTTP 404, a concurrent duplicate receiving HTTP 409, exactly one audit row, retained request and key identity, and unchanged reservation headroom. The process-interruption and verified-zero tests also passed. The first combined run exposed a test harness import that replaced database environment values before spawning the recovery subprocess. The browser server helpers now load that mock fixture only where needed. [FastAPI contract evidence](../../.local-lab/accounting-benchmark-1DLPCL/postgres-verified/conservative-settlement-contract.json) · [Disposable PostgreSQL suite](../../.local-lab/accounting-benchmark-1DLPCL/postgres-verified/test.log)

Visible Chromium 156.0.8078.4 with sandboxing enabled used staged assets, real FastAPI and disposable PostgreSQL 16.6. After refresh it showed the owner estimate with provider-reported tokens and cost still unknown, the same reservation headroom, and the original rate-limited outcome. The admission panel changed from blocked to undetermined. These are fixture results. [Browser checks](../../.local-lab/accounting-benchmark-1DLPCL/postgres-verified/accounting-browser.json) · [Before](../../.local-lab/accounting-benchmark-1DLPCL/postgres-verified/before-estimate.png) · [After](../../.local-lab/accounting-benchmark-1DLPCL/postgres-verified/after-estimate.png)

The checkpoint passed **114 focused tests**, **1,047 offline tests**, **three disposable PostgreSQL tests**, TypeScript and the staged production build, and the Node frontend contracts. To include the visible browser assertions in the disposable accounting suite, set `ARIA_RECONCILIATION_MISSION_ASSETS` to the staged Vite build and `ARIA_RECONCILIATION_SQL_DIR` to a fresh artifact directory. [Focused suite](../../.local-lab/accounting-benchmark-1DLPCL/focused-final.log) · [Offline suite](../../.local-lab/accounting-benchmark-1DLPCL/offline-final.log) · [Staged build](../../.local-lab/accounting-benchmark-1DLPCL/build.log)

### Single-specialist preparation

The runner now selects only C12 from the unchanged 17-case corpus. Seven source digests matched. C12 has two sanitized retained observations from the revoked-session fixture. The deterministic classifier abstains from comparison because it has no normalized pair. The runner keeps the reference label local and checks the model's reported disposition against it after confirming that the response cites the actual cataloged evidence. Semantic evaluation of the rationale still requires human review.

The configured `deepseek/deepseek-v4-flash` route is `baidu/fp8`, with fallback disabled. The approved stored tariff was valid at preflight at $0.01456 per million input tokens and $0.02912 per million output tokens. The prepared envelope permits one call, up to 1,536 output tokens, and at most 11,600 total reserved tokens and **$0.000338** in conservative reservations. Under the observed engagement cap, this ceiling would leave at least $0.048157 in reservation headroom. After reconciliation, the runner checks live endpoint pricing and the saved key identity, rechecks the exact sanitized payload against budget admission before dispatch, and stops on HTTP 429. Any queued challenge would require a separate approval and execution. [Read-only prepared pilot](../../.local-lab/accounting-benchmark-1DLPCL/pilot-preflight/result.json)

The actual preflight stopped at `unknown_usage` before a provider request or a task write. This checkpoint has zero new provider inference requests, zero model decisions to score, and **$0.00** in new API expenditure. C08 billing remains unresolved. Repeat the read-only preparation with the first command below when the approved API is available. The separate `--execute` flag is for an authorized, admitted pilot after settlement.

```sh
output=$(mktemp -d .local-lab/accounting-benchmark-XXXXXX)
.venv/bin/python -m integration.saved_review_acceptance \
  --session c5486358-599b-4c07-89f3-f590096a3c80 --output "$output/pilot-preflight"
```
