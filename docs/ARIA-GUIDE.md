# ARIA Project Guide

ARIA helps security engineers investigate authorized environments and reason from evidence. Start with the mission objective, record what is known and uncertain, and check each conclusion against its sources. **Mission Control** includes retained traffic, evidence review, and report sign-off. [Official goal](../GOALS.md) · [vNext architecture](ARIA-VNEXT.md)

## How ARIA works

```mermaid
flowchart TD
    accTitle: ARIA system overview
    accDescr: The researcher uses Mission Control. The API checks access and scope before reading evidence or coordinating analysis. Models and the isolated worker have separate controls.
    researcher["Researcher"]
    console["Mission Control"]
    api["FastAPI<br/>Identity, ownership, and scope"]
    ledger[("PostgreSQL<br/>Evidence, tasks, and decisions")]
    review["Specialists<br/>Evidence review"]
    model["Optional model<br/>Sharing and budget checks"]
    worker["Isolated worker<br/>Separate job policy"]

    researcher --> console
    console <--> api
    api <--> ledger
    api <--> review
    review <--> model
    api <--> worker
```

Saved traffic can be inspected without a live target or model. When analysis uses a model, ARIA checks the engagement's data-sharing rules and reserves budget before sending approved data. A specialist's conclusion is a claim to review. A finding needs supporting evidence, and a report needs human sign-off.

```mermaid
flowchart TD
    accTitle: From observation to report
    accDescr: Saved observations support a hypothesis. The researcher checks evidence and controls. An unsupported claim stays open. A supported finding can proceed to human sign-off.
    saved["Saved observation"] --> claim["Candidate explanation"]
    claim --> assess{"Claim supported?"}
    assess -->|Yes| finding["Verified finding"]
    assess -->|Unclear| open["Record what is missing"]
    assess -->|No| rejected["Record the rejection"]
    finding --> signoff["Human review and report sign-off"]
```

## Use Mission Control

1. **Open an engagement you own.** Sign in and select it under **Sessions**, or choose **New session** for a controlled lab. Use **Settings** to check its scope and authorization profile.
2. **Start with saved evidence.** In **Traffic → Import HAR**, choose a sanitized HTTP archive from a controlled lab. Leave body previews off unless the text has been reviewed. Open a capture to see what ARIA retained.
3. **Follow the evidence.** Use **Asset Graph** for recorded hosts and services, **Exploration Graph** for relationships among investigation records, and **Investigation** for observations, hypotheses, and findings. Missing data and disagreements are reasons to narrow a claim.
4. **Check progress and review the report.** Use **Tasks**, **Operations**, and **Events** to check unfinished work. In the research workspace, **Settings → Reviewed reports and outcomes** opens review and sign-off. **Investigation** previews reports and offers a signed ZIP when available.

## Start a local copy

From the repository root, use Python 3.11. Run `bash setup.sh`, provision a **new disposable PostgreSQL database**, and configure `DATABASE_URL`, `SECRET_KEY`, and `FERNET_KEY` in a private `.env`. Keep signing and encryption keys persistent. Redis is optional. The dashboard build supports Node 20.19+ in the Node 20 series or Node 22.12+.

```bash
source .venv/bin/activate
python -m alembic upgrade head
python -m api.bootstrap_admin
npm --prefix web/mission-control ci --ignore-scripts
npm --prefix web/mission-control run build
python -m uvicorn api.main:app --host 127.0.0.1 --port 7000 --workers 1
```

Open [local Mission Control](http://127.0.0.1:7000/login?next=mission). The commands above assume a new database. For existing data, review schema adoption and backup requirements first. [Environment configuration](../README.md#run-aria-locally) · [Database changes](ARIA-DEVELOPER.md#database-and-validation)

## What has been demonstrated

| Area | Evidence |
| --- | --- |
| Saved evidence and review | Controlled tests cover import, evidence attribution, review, and report gates. A visible Chromium run covered saved-review handoff against disposable PostgreSQL with mocked model responses. |
| Live model sample | A separate November 22 saved-evidence comparison received two billed model responses. It covered one comparison with a same-model challenge. |
| Live lab | The November 23, 2026 acceptance recorded worker receipts and passed 20 of 21 browser checks. Two provider requests returned HTTP 429, leaving the full model-driven workflow unverified. |
| Independent review | Frozen comparison cases exist. The documented evaluations lack an independent senior-engineer baseline and a completed live team comparison. |
| Reliability | The owner accepted a four-hour synthetic run. The eight-hour run was deferred and five supervised operational days remain unverified. |

[Engineering guide](ARIA-DEVELOPER.md) · [Recorded project progress](../PROGRESS.md)
