# ARIA product and engineering goals

**ARIA is an adaptive cybersecurity investigation and reasoning platform that assists security engineers in understanding complex situations, organizing technical knowledge, constructing evidence-driven plans, proposing appropriate technical actions, interpreting observations, revising hypotheses, and reaching verifiable conclusions within explicitly authorized environments.**

ARIA supports investigation and reasoning for Bug Bounty, authorized penetration testing, CTF environments, isolated cybersecurity laboratories, security audits, and general cybersecurity assistance without operational execution. The value of the platform comes from contextual understanding, durable memory, evidence accuracy, orchestration, adaptability, usability, and human control. Its records and verification rules remain useful independently of the selected model.

## Architecture commitments

- Fedora owns the FastAPI Control Plane and the authoritative PostgreSQL mission state. Redis and Celery provide coordination where needed. The existing Kali VM is the separate execution environment.
- The mission uses one selected OpenRouter model across logical cognitive roles. Software enforces policy, budget, dependencies, state transitions, evidence integrity, and verification.
- Mission Workspace starts with conversation. Owners can inspect the plan, provenance, evidence, and history in the same mission.
- The Asset, Reasoning, and Evidence graphs connect mission records. Conclusions retain their supporting evidence and their history when revised.
- Every operational action requires explicit authorization from a human for the specific action. Scope, policy, and acceptance criteria also apply. Analysis of retained local information can proceed without interacting with a target.

## Acceptance

Measure mission understanding on documented cases. Prove authorization, isolation, evidence integrity, durable recovery, budget accounting, and browser contract conformity independently. Use the same reasoning inputs when comparing the selected model alone with ARIA-assisted reasoning. Attribute every measured result to the revision, fixture, and environment that produced it.

[Engineering guide](docs/ARIA-DEVELOPER.md) · [Architecture and migration](docs/ARIA-VNEXT.md) · [Historical plans](PLANS.md) · [Validation history](PROGRESS.md)
