# Retained-evidence reasoning evaluation

## Frozen inputs and provenance

The v2 corpus contains 17 questions. Nine carry forward the original recorded-evidence questions and eight add retained controls for owner/nonowner behavior, revoked sessions, role changes, query multiplicity, timing, redirects and duplicate replay. Source manifests bind seven artifacts, including the synthetic archive, a retained HTTP receipt, recorded browser checks, the controlled authorization verifier, the previous HTTP cohort and disposable PostgreSQL readback. All seven digests matched in this run.

The operator corpus is `evaluation/fixtures/competence/blinded-evidence-v2.json`. Its SHA-256 is `0c0f1588d0683307c72d218a7841f1bea875ada3d6793e8336de0902c4e341f1`. The blinded packet digest is `87222102d47d8ccc6d71108a2f9d484633fa939ee86a279723b5903b626f3c15`. The packet contains case questions, sanitized observations and opaque comparison context for three recorded pairs. The operator corpus separately holds citations, dispositions and reference reasoning. Distribution should use the exported packet. No case labels were sent to a model.

The design key has four supported, eight rejected and five inconclusive claims. Cases share sources and include engineering-authored fixtures. No independent reviewer submissions were available. A second reviewer authoring the source and independent blinded assessment remain unverified.

## Results on the same packet

| Arm | Observed result |
| --- | --- |
| Deterministic HTTP comparison | 14 incomparable cases. The three typed pairs produced one parameter difference, one captured authentication-context difference, and one temporal difference. The detector adjudicates comparison eligibility, so claim-disposition coverage is 0/17. |
| Single specialist | Live arm unexecuted. Correctness, error rates, latency, token usage and billable cost are unavailable. |
| Specialist and independent challenge | Live arm unexecuted. The fixture exercise verifies handoff and replay contracts. It does not measure improvement over a single model call. |
| Blinded human reference | Zero submissions. Human agreement and independent calibration are unavailable. |

The scorer now measures positive cases rejected by a reviewer separately from positive cases left inconclusive. It also measures correct abstention on questions with insufficient evidence. Denominators apply to reviewed cases, and coverage and missing cases are reported explicitly. Fixture scores remain separate from independent reviews.

A fair live comparison should select the same cases in all arms and bind case ID, packet digest, exact sanitized observations, model, receipt and task run ID. Compare the first pass and coordinated challenge at their measured costs. Include a blind standalone second pass with the same total token and request cap as the coordinated arm before attributing gains to coordination rather than extra inference. Score after collection against the design key and independently submitted assessments. The existing receipt scorer for the older saved-review pilot remains bound to its own cohort.

## Citation regression

A controlled provider-response fixture declared a claim supported while citing both an offered observation and an unavailable control. The previous saved-review parser accepted the response, leaving the downstream result normalizer to remove the invalid citation and mark the task blocked. That could leave a supported claim record with only the surviving citation. The regression failed on the previous parser. The saved-review path now validates every cited ID against the observations supplied to that call, rejects the mixed-citation response, retains no hypothesis, and creates no dependent challenge. This is a measured safety and attribution correction on a mocked output. It does not imply higher live reasoning accuracy.

## Provider and operational state

Authenticated read-only ARIA status confirmed `labadmin`, OpenRouter `deepseek/deepseek-v4-flash`, an existing budget approval record, and an unexpired saved tariff at readback. The approved cap was $0.05. Remaining reservation headroom was 28 calls, 359,156 tokens and $0.048810. The snapshot had no listed blocker and remained undetermined for the exact request. The historical engagement was not populated with this separate packet; no owner-bound task or request-specific admission for the new evaluation was established. No live request was attempted. This phase made zero provider calls, used zero provider tokens, and incurred **$0.00**. No new 429 response was observed.

Mission Control's existing retained-review UI passed a focused visible, sandboxed Chromium regression against real FastAPI and disposable PostgreSQL. Two valid mocked responses completed the parent and dependent challenge after the parser change. The run confirmed replay without an additional call, stale-edit handling, owner isolation and final disposition readback. It reported zero uncaught page errors. The retained results are in `.local-lab/evidence-postgres/aria-evidence-4578815da459/`. The new evaluation score remains a local artifact. A live single-versus-team dashboard and production browser acceptance remain open. Katana, Playwright, ZAP and SQLmap were last observed registered and unadvertised. This phase did not recheck or deploy them. Existing authorization, budget and blocked goal status were preserved.

## Reproduction

Run from the repository root and choose a new artifact directory.

```sh
corpus=evaluation/fixtures/competence/blinded-evidence-v2.json
sha=0c0f1588d0683307c72d218a7841f1bea875ada3d6793e8336de0902c4e341f1
out=$(mktemp -d .local-lab/independent-reasoning-XXXXXX)
for mode in export baseline score; do
  .venv/bin/python -m evaluation.blinded_evidence --corpus "$corpus" --sha256 "$sha" "$mode" --output "$out/$mode.json"
done
.venv/bin/python -m unittest tests.test_blinded_evidence tests.test_team_tasks -q
```

Use the [blinded submission format](blinded-evidence-evaluation.md) to collect independent reviews. Append those files to the `score` command and choose a fresh output path. This run's baseline, packet and empty intake report are in `.local-lab/independent-reasoning-OHlUTw/`.

All 41 focused tests and 1,037 full offline tests passed. The final offline suite took 52.574 seconds. The targeted disposable PostgreSQL and visible Chromium workflow passed in 19.104 seconds.
