# ARIA Product and Engineering Goals

## Product outcome

Make Mission Control the place where a researcher can bring in saved evidence, coordinate specialist review, understand what is ready, and prepare a report for sign-off. The next release should make this flow usable in a single engagement from import through review, with a clear next action when a dependency is missing.

## Delivery milestones

| Priority | Build | Acceptance |
| --- | --- | --- |
| 1. Mission Control | Create a guided engagement view with scope, progress, recent evidence, work awaiting review, and the next available action. Give operators direct links from a status or event to its source record. | In a browser, a researcher can select an engagement, import a saved capture, review its evidence and open the report draft. Confirm keyboard navigation and preserve session context after refresh. |
| 2. Review orchestration | Reuse durable tasks to coordinate saved-evidence review automatically. Assign independent reviews in parallel, run dependent reviews after their inputs are available, and surface conflicting interpretations and missing citations. | A controlled case reaches the same review state after restart. Duplicate delivery creates one result. Reviewers distinguish supported claims, conflicting observations, and insufficient evidence. Every conclusion cites the records available to that review. |
| 3. Tool integration | Standardize passive imports and read-only capability status. Show which adapter registered, which version was observed, whether it is compatible, and which evidence record came from it. | Supported imports produce typed records with source and integrity data. Unavailable adapters show an actionable reason. An operator can inspect the original record from Mission Control. |
| 4. Engagement setup | Provide Private Lab and CTF setup templates with disposable fixtures, explicit scope, and clear readiness messages. In Bug Bounty, show the reviewed program rules next to imported evidence and the report draft. | A developer can complete local acceptance using fixtures. A researcher can trace a Bug Bounty report to a current program scope, attributable records, and a recorded human decision. |

Deliver the first review workflow through the UI, API, and durable store before adding more integration surfaces. Each change should improve a user-visible behavior. Use focused checks to verify it, then record the result and remaining gaps in the progress ledger. [Coding agent guide](AGENTS.md) · [Project overview](docs/ARIA-GUIDE.md) · [Architecture](docs/ARIA-DEVELOPER.md)

## Engagement rules

Keep server-side ownership, approved scope, program exclusions, data sharing, and budget controls in the common path. Private Lab and CTF templates should collect the required details once and explain any remaining restriction. Validate their behavior using saved lab records, inert disposable services, and fixture adapters.

For Bug Bounty, check the current program rules and confirm the exact assets and activities are in scope before beginning work. Record the applicable scope, exclusions, permitted methods, and reporting channel. Resolve ambiguous authorization with the program owner. Automate evidence organization and report drafting. Keep review, sign-off, and submission with the researcher.

## OpenRouter validation

Use the owner's private local test login at runtime and the provider key from the existing secret configuration. Keep credentials out of the repository, logs, and model input. Validate OpenRouter with the configured `deepseek/deepseek-v4-flash` model in an execution-disabled test engagement. Check sharing, current tariff, and an approved model budget before making a bounded request using synthetic text.

Record the response status, requested and reported model, receipt or accounting result, and elapsed time. Show rate limits, unavailable responses, and unknown usage accurately. Continue local engineering with fixtures when live validation is unavailable.

## Acceptance history

[Plans](PLANS.md) defines the original acceptance criteria. [Progress](PROGRESS.md) records the tested revision, environment, and measured results. The November 23 live acceptance was partial. The accepted four-hour synthetic run, the deferred eight-hour test, and the unverified five-day operational schedule retain their separate dispositions. Independent reviewer comparisons require independently authored assessments. [Recorded owner decision](integration/fixtures/operational-reliability-owner-decision.json)

The former roadmap is available at Git revision `6f9e1c1f69603ecc1f5d0146b45051f70f06b2c4`.
