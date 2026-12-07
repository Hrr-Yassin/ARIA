# ARIA

**An adaptive cybersecurity investigation and reasoning platform for authorized environments.**

ARIA helps security engineers frame objectives, organize technical knowledge, interpret observations, revise hypotheses, and reach conclusions that can be checked against evidence. [Official goal](GOALS.md) · [vNext architecture and migration](docs/ARIA-VNEXT.md)

Open **Mission Workspace** to save a brief, review objectives and their evidence, and inspect the mission history. Mission Control remains available for retained traffic, reports, and existing engagement records. [Local workspace](http://127.0.0.1:7000/mission-workspace)

[Mission Control tour](#mission-control-tour) · [Verified results](#verified-results) · [How it works](#how-it-works) · [Run locally](#run-aria-locally)

[![Mission Control Agents view: the coordinator linked to six specialist roles, ring segments showing each role's tasks by state, dependency handoffs between roles, and a legend](assets/portfolio/screenshots/agents.png)](assets/portfolio/screenshots/agents.png)

*Mission Control › Agents. Every node, ring segment and handoff is derived from the registered roster and the recorded team ledger of a local lab engagement. Captured in Chromium on 28 November 2026.*

## Mission Control tour

Mission Control is ARIA's browser interface for running and reviewing an engagement. These captures come from a local lab deployment and show its recorded state as stored: 28 specialist tasks, 4 catalogued evidence records, and model calls the provider rate-limited. Dark theme shown; a light theme is one click away.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/overview.png"><img src="assets/portfolio/screenshots/overview.png" alt="Overview: the current mission, its scope and campaign state, a five-step engagement path with the next available action, and work awaiting review"></a>
      <br><b>Overview</b> · the current mission, the engagement path, and the next available action.
    </td>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/control-center.png"><img src="assets/portfolio/screenshots/control-center.png" alt="Control Center: campaign lifecycle controls, resource rings for model calls, tokens, cost and worker slots, task progress, and the effective policy tiles"></a>
      <br><b>Control Center</b> · campaign controls, budget and worker resources, and the policy the backend enforces.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/communication.png"><img src="assets/portfolio/screenshots/communication.png" alt="Communication: a handoff map between agent roles and a list of recorded assignments, dependency handoffs and shared evidence"></a>
      <br><b>Communication</b> · how agents hand work to each other, from relations stored in the ledger.
    </td>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/tasks.png"><img src="assets/portfolio/screenshots/tasks.png" alt="Tasks: a progress bar of 28 tasks by state above a table of tasks with agent, state, attempts and creation time"></a>
      <br><b>Tasks</b> · every specialist task with its state, attempts, and overall progress.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/events.png"><img src="assets/portfolio/screenshots/events.png" alt="Events: source availability badges, a bar strip of retained records over time stacked by source, and the event timeline"></a>
      <br><b>Events</b> · retained records over time by source; select a bar to narrow the timeline.
    </td>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/analytics.png"><img src="assets/portfolio/screenshots/analytics.png" alt="Analytics: tiles for model calls, reserved tokens, reserved cost, failed attempts and median response time above the engagement limits"></a>
      <br><b>Analytics</b> · model calls, tokens and cost against the engagement's limits, failures, and response time.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/operations.png"><img src="assets/portfolio/screenshots/operations.png" alt="Operations: execution state and containment, and an AUTO run history in which unsupported goals and denied model budgets appear as blocked"></a>
      <br><b>Operations</b> · execution state, containment, and the AUTO runs the safety controls refused.
    </td>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/infrastructure.png"><img src="assets/portfolio/screenshots/infrastructure.png" alt="Infrastructure: health of FastAPI, PostgreSQL, Redis and the Kali worker, worker capabilities, and typed worker tool profiles"></a>
      <br><b>Infrastructure</b> · service health and the capabilities the isolated worker advertises.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/sessions.png"><img src="assets/portfolio/screenshots/sessions.png" alt="Sessions: a searchable index of engagements with status and date filters"></a>
      <br><b>Sessions</b> · find, filter and open engagements.
    </td>
    <td width="50%" valign="top">
      <a href="assets/portfolio/screenshots/research-workspace.png"><img src="assets/portfolio/screenshots/research-workspace.png" alt="Research workspace: the session list, the conversation with ARIA, the objective composer with goal and mode selectors, and evidence tabs"></a>
      <br><b>Research workspace</b> · chat, proposal review and evidence tabs, in the same visual system.
    </td>
  </tr>
</table>

## Verified results

The development preview has recorded browser and database checks. The validation log identifies the tested revision and describes the checks and their scope. [Recorded validation](https://github.com/Hrr-Yassin/ARIA/blob/4240203917012c31dc3be4e1c0f407b8dc10c50b/PROGRESS.md)

## How it works

```mermaid
flowchart LR
    accTitle: ARIA evidence workflow
    accDescr: The researcher reviews engagement scope in the browser. FastAPI checks ownership and scope before reading records. The researcher reviews the evidence and signs off on reports that meet the review criteria.
    Scope["Engagement scope"] --> UI["Browser workspace"]
    UI <--> API["FastAPI"]
    API <--> DB[("PostgreSQL<br/>Evidence and decisions")]
    API --> Review["Evidence review"]
    Review --> Report["Human report sign-off"]
```

- **Work within scope.** ARIA checks identity, ownership, and engagement scope on the server.
- **Follow the evidence.** Keep observations, specialist conclusions, and reviewed findings linked to their source records.
- **Review before sharing.** Check supporting evidence and unresolved work before signing off on a report.

## Run ARIA locally

Use **Python 3.11** and a **new local PostgreSQL database**. Redis is optional. The basic browser workspace runs without a model key or an execution worker.

### 1. Install

```bash
git clone https://github.com/Hrr-Yassin/ARIA.git
cd ARIA
bash setup.sh
source .venv/bin/activate
```

### 2. Configure

Create an empty PostgreSQL database and a role with permission to create its schema. Create a private `.env` in the project root. Replace each value in angle brackets with your own value.

```dotenv
DATABASE_URL=postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/<database>
SECRET_KEY=<signing-key>
FERNET_KEY=<encryption-key>
KALI_AGENT_TOKEN=<worker-authentication-token>
```

Generate the signing key, worker token, and encryption key with these two commands. Save the values in `.env` and keep them stable across restarts.

```bash
python -c 'import secrets; print("SECRET_KEY=" + secrets.token_hex(32)); print("KALI_AGENT_TOKEN=" + secrets.token_hex(32))'
python -c 'from cryptography.fernet import Fernet; print("FERNET_KEY=" + Fernet.generate_key().decode())'
```

### 3. Build Mission Control

Mission Control is a Vite bundle served from `web/static/mission`, which is not committed. Build it with Node 20.19 or later (22.12 or later on Node 22), and rebuild after changing `web/mission-control`. Without the bundle, `/dashboard` serves the earlier operations page.

```bash
npm --prefix web/mission-control ci --ignore-scripts
npm --prefix web/mission-control run build
```

### 4. Start

```bash
python -m alembic upgrade head
python -m api.bootstrap_admin
python -m uvicorn api.main:app --host 127.0.0.1 --port 7000 --workers 1
```

Open [Mission Control](http://127.0.0.1:7000/login?next=mission) or the [research workspace](http://127.0.0.1:7000/login) and sign in with the administrator you created. Use one API process because some live state is process-local. Back up and verify existing databases before migrating them.

## Development

```bash
python -m unittest discover -s tests -t . -q
node tests/frontend_contracts.cjs
```

Use disposable PostgreSQL and Redis for service integration.

[Project documentation](docs/) · [Coding agent guide](AGENTS.md) · [CI checks](.github/workflows/ci.yml)
