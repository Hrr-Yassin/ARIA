# Real OpenRouter saved-review pilot

## Outcome

The first exact saved-review request passed ARIA's existing admission checks, committed its reservation, and reached OpenRouter. OpenRouter returned HTTP 429 without a model response or usage receipt. The pilot stopped after that single physical request. The success criterion of a provider-backed, independently assessed conclusion remains unmet.

## Frozen inputs and citation audit

The unchanged [17-case corpus](../../evaluation/fixtures/competence/blinded-evidence-v2.json) has SHA-256 `0c0f1588d0683307c72d218a7841f1bea875ada3d6793e8336de0902c4e341f1`. Its [blinded packet](../../.local-lab/independent-reasoning-OHlUTw/export.json) has digest `87222102d47d8ccc6d71108a2f9d484633fa939ee86a279723b5903b626f3c15`. All seven source digests matched. Case IDs and within-case evidence IDs were unique, and all operator-key citations and explicit conflict pairs resolved. The blinded packet omitted the key. The existing scorer distinguishes rejecting a positive control, abstaining on a positive control, and correctly abstaining when evidence is insufficient.

| Case | Retained provenance | Deterministic comparison | Specialist | Challenge |
| --- | --- | --- | --- | --- |
| C08 | E1 projects header names and version presence from a retained HEAD response. Local readback confirmed both version fields. | Incomparable, no normalized pair | Exact admission passed. One HTTP 429, zero conclusions. | Unexecuted |
| C12 | E1 and E2 project a controlled revoked-session denial and its repeat from fixture c01. Both saved outcomes were HTTP 401 without private content. | Incomparable, no normalized pair | Unexecuted | Unexecuted |
| C15 | E1 projects an HTTP 302 fixture with no recorded destination exchange. | Incomparable, no normalized pair | Unexecuted | Unexecuted |

The full-corpus deterministic baseline still distinguishes one query difference, one captured authentication-context difference and one temporal difference. Fourteen cases lack comparable structured pairs. Deterministic eligibility is separate from claim-level correctness. There were zero scorable specialist outputs, zero scorable challenge outputs and zero independent human submissions. Accuracy, false positives, false negatives, abstention correctness, citation quality and challenge effectiveness therefore have no measured rate in this pilot.

For the admitted request, ARIA sent one owner-cataloged, sanitized text projection with an immutable ledger ID and a local artifact-digest binding. OpenRouter received the blinded claim, projected text and citeable ID. It received no evaluation key, raw capture, target address, credential, cookie, or authorization value from the evidence. The saved-review privacy checks and the pilot guard both checked the payload. The guard matched the wrapped prompt and system hashes at exact preflight and dispatch. The output would have had to cite the supplied ID and remain unverified. No output was accepted on this attempt.

## Admission, provider and ledger

Normal local API login authenticated `labadmin`. Application and SQL status agreed on the existing private-lab profile, `redacted_metadata` provider-sharing policy, and existing OpenRouter model `deepseek/deepseek-v4-flash`. The stored quote was unexpired and its pinned endpoint, `baidu/fp8`, was present in the authenticated model catalog. The authenticated endpoint rates matched the approved tariff at **$0.01456 per million input tokens** and **$0.02912 per million output tokens**. The pilot allowed no provider or model fallback. [OpenRouter model and pricing](https://openrouter.ai/deepseek/deepseek-v4-flash).

| Control or observation | Result |
| --- | --- |
| Existing approved engagement cap | $0.050000 |
| Owner's mission ceiling | $2.00 |
| Headroom before the attempt | 28 calls, 359,156 reserved tokens, $0.048810 |
| Upper bound for the proposed full pilot | 6 calls, 69,600 reserved tokens, $0.002028 |
| Exact C08 preflight | `ready: true`, for the actual owner-bound task and prompt |
| Exact C08 reservation | 9,261 tokens of conservative input/framing allowance plus a 1,536-token output cap, **10,797 reserved tokens** total |
| Reserved cost | **$0.000315**, committed before dispatch |
| Real inference sends | **1**, with no retry |
| HTTP latency | **532.338 ms** client-observed |
| OpenRouter response | **429**. Numeric code 429. No retry interval, quota counters, or recognized reason hint in retained diagnostics. |
| OpenRouter generation ID, actual tokens and billed cost | Unreported |
| SQL attempt ID | `77e963a4-2ce9-4818-bdcf-8102e3615016` |
| Application logical request ID | `64ef242b-6867-4197-80a7-b670fe3e0810` |
| Accounting stop | `unknown_usage`. Exact check-only revalidation of the same payload returned HTTP 409 `model_accounting_inconsistent`. |
| Headroom after the attempt | 27 calls, 348,359 reserved tokens, $0.048495. Further admission remained blocked. |

**Actual billing is unverified.** The reported-cost counter was unchanged and unknown-cost attempts increased by one. The post-run key metadata showed the same $1.999524166 key-limit headroom as preflight and listed daily usage as zero. A per-key snapshot does not substitute for a per-request billing receipt or prove the account credit balance. Account-wide credit verification requires a management credential, which was not used. [OpenRouter key information](https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key) · [OpenRouter credits endpoint](https://openrouter.ai/docs/api/api-reference/credits/get-remaining-credits).

The evidence establishes a rate-limited response from the pinned route. It does not establish whether the restriction came from the upstream shared pool or another provider limit. The raw upstream response was discarded. No source classification can be recovered retroactively. The existing engagement budget was sufficient for the exact request, and the application admission gate was not the cause of the first 429. No budget settings, saved tariff, credentials or sharing permissions changed. The attempt and its reservation were retained through ARIA's normal accounting.

Replaying the blocked task through the existing coordinator made zero additional calls and left the ledger cursor, attempt list and accounting counters unchanged. The replay check forbade provider dispatch. It did not supply any model response. No challenge, target request, native tool or offensive workflow ran.

## Targeted correction and verification

The real attempt exposed an attribution defect. Accounting retained `rate_limited`, while the saved-review task published only `provider_unavailable`. A focused regression reproduced the mismatch. The shared public error map now preserves HTTP 429 on the saved-review task. The OpenRouter diagnostics also retain a documented `limit_source` value when it matches a fixed allowlist. They continue to discard raw provider metadata, messages and arbitrary source values. This changes future diagnostics only. The recorded live task and billing ledger were left intact. [OpenRouter rate-limit source guide](https://openrouter.ai/blog/llm-api-rate-limits/).

The existing replay, privacy and receipt tests ran alongside the new rate-limit regression. **91 focused tests** and **all 1,038 offline tests** passed. The full offline suite took 48.627 seconds. These software checks establish transport, accounting and task behavior. No prompts or frozen labels were changed after the live failure.

## Reproduction and artifacts

[The pilot runner](../../integration/saved_review_acceptance.py) uses the existing owner check, evidence catalog, saved-review coordinator, exact check-only admission and committed reservation. Its default mode performs read-only preflight. The recorded run used the explicit `--execute` flag after the read-only check. That flag does not clear the accounting stop or retry a previously attempted task.

From the repository root, read-only preflight can be reproduced with:

```sh
out=$(mktemp -d .local-lab/real-saved-review-XXXXXX)
.venv/bin/python -m integration.saved_review_acceptance \
  --session c5486358-599b-4c07-89f3-f590096a3c80 --output "$out/preflight"
```

The actual run is retained under `.local-lab/real-saved-review-bCIrtr/`. The [pilot artifact](../../.local-lab/real-saved-review-bCIrtr/pilot/result.json) binds the physical request, admission, wire hash and durable attempt. The [assessment](../../.local-lab/real-saved-review-bCIrtr/pilot/assessment.json) records outcome coverage and verifies each accounting delta. The [blocked replay](../../.local-lab/real-saved-review-bCIrtr/pilot/blocked-replay.json) records exact check-only denial and zero repeated inference.

Broader validation still requires a provider response with a reconciled receipt, an admitted follow-up challenge, and blinded independent judgments for the same frozen evidence. The previous goal status and deployment were preserved.
