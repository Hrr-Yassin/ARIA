# Deployment and rollback procedure

**Nothing here has been executed.** It needs the owner's approval of one manifest:

```
I approve deploying manifest <sha256 of docs/deployment-manifest.json> with the procedure in docs/deployment-procedure.md.
```

`docs/deployment-manifest.json` names the deployed and the candidate commit, their fingerprints and the
SHA-256 of every served file. `integration/deployment_manifest.py build` regenerates it from git objects
only; a changed manifest needs a new approval.

## What changes

| | |
|---|---|
| Deployed now | `a7203e8`, fingerprint `4a75836bb8cceb0a` |
| Candidate | named in the manifest |
| Database | no migration; revision stays 0005 |
| Dependencies | none |
| Settings | `BROWSER_DISCOVERY_ENABLED` (off by default); `OPENROUTER_ROUTE_ENDPOINTS` (4) and `OPENROUTER_ROUTE_PRICE_FACTOR` (1.5), which shape only quotes refreshed after deployment. Set `OPENROUTER_ROUTE_ENDPOINTS=1` to keep pinning the single cheapest endpoint |
| Model routes | an existing approved quote keeps its single endpoint. A quote refreshed afterwards lists up to four structured-output endpoints priced within 1.5x of the cheapest, tried in order with fallbacks disabled; its price ceiling and conservative rate cover the whole set, so the owner approves the ceiling. Replies naming the catalog's dated slug of the configured model (`deepseek/deepseek-v4-flash-20260423`) are accepted; other models are still rejected |
| Secrets, units, approvals, authorization policy | unchanged |
| API | new `GET /api/engagements/{id}/policy` (effective policy and reasons) and `POST /api/pentest/{id}/campaign/restart`; campaign status and health declare `controls`; tool readiness adds lifecycle, execution and descriptors; an owner-submitted task equal to an open one gets 409 `duplicate_task`; the accounting view no longer answers 503 for profiles that deny model sharing, and reports zero usage (instead of unknown) for an engagement that has no usage ledger yet, as admission already did. That last one is the only change to existing data the rehearsal sees, and it is declared in `integration/rehearse_deployment.py` |
| Budgets | no existing budget changes at deployment. Afterwards, saving a *first* Lab or CTF profile on an engagement that still has its untouched creation budget ($0.50, never used) sets the $1 Lab/CTF default and logs it; refreshing a tariff renews an approved quote only at an unchanged or lower price |
| Testing intensity | new profile field (passive, standard, aggressive), enforced by `check_operation`; profiles saved before it have none and keep their old behaviour |
| Worker | **not deployed by this procedure**; the candidate works with the deployed worker's code (rehearsed). `worker/app.py` and `worker/store.py` change only how a worker that lost its database lock ends; deploy them with the next worker update |
| Browser interface | one goal in the list and its details; Mission Control's guided profile form, Control Center, agent topology and Bug Bounty program card need `web/static/mission` rebuilt (step 6a) |

## Steps

Run as the service's user, from the candidate worktree unless noted. `MAIN` is the checkout the service
runs from.

1. **Quiet.** In Mission Control: no active run, no waiting approval, campaigns paused.
2. **Check the candidate.** `python -I integration/deployment_manifest.py verify --tree .` and
   `python -I integration/deployment_manifest.py verify --tree MAIN --state deployed` both report that
   every file matches.
3. **Back up.** Outside the repository, mode 600:
   `podman exec aria-postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > ~/aria-backups/before.dump`
   and confirm `pg_restore --list` reads it.
4. **Stop** before any file changes: `systemctl --user stop aria.service`.
   The running process imports modules lazily and serves `web/` from disk, so files must not change under it.
5. **Switch.** `git -C MAIN switch --detach <candidate commit>`.
6. **Verify on disk.** `python -I integration/deployment_manifest.py verify --tree MAIN`.
6a. **Rebuild Mission Control.** Keep the old bundle: `cp -a MAIN/web/static/mission ~/aria-backups/mission-before`,
   then `npm --prefix MAIN/web/mission-control run build` (uses the installed, locked `node_modules`).
7. **Start.** `systemctl --user start aria.service`.
8. **Verify running.** `curl -sI http://127.0.0.1:7000/api/health` answers 200 with
   `x-aria-build:` equal to the candidate fingerprint. Sign in; open an existing engagement; confirm its
   runs, approvals and campaign state.

If any of 6–8 fails, roll back.

## Rollback

1. `systemctl --user stop aria.service`
2. `git -C MAIN switch --detach a7203e8`; if step 6a ran, restore the bundle:
   `rm -rf MAIN/web/static/mission && cp -a ~/aria-backups/mission-before MAIN/web/static/mission`
3. `python -I integration/deployment_manifest.py verify --tree MAIN --state deployed`
4. `systemctl --user start aria.service`; `x-aria-build` must be `4a75836bb8cceb0a`.

The database needs no change: both builds use the same schema, and the rehearsal read every resource of
old and new engagements on the old build without an error. Differences after a rollback:

- A `web_mapping` run or campaign created by the candidate stays readable. The old build cannot continue
  it: its runs answer `unsupported_goal`.
- `max_runs` and `runs_completed` are ignored.
- Research candidates recorded by the candidate remain, unverified.
- Profiles saved by the candidate keep their `intensity` field; the old build ignores it and enforces only
  the capability lists, which the presets already narrowed to the chosen intensity.
- A $1 Lab/CTF default budget set by the candidate stays; the old build treats it as an approved budget.
- A quote refreshed by the candidate keeps its route list; the old build reads only its first endpoint and
  pins it, at the quote's ceiling price, which is never below that endpoint's own price.
- Campaigns started by a restart stay ordinary campaigns. Duplicate-task refusals and the policy view disappear;
  the old build's accounting view again answers 503 for profiles that deny model sharing.

Restore the dump only if the database itself was damaged; a restore also discards work done since.

## Rehearsal

`python -m integration.rehearse_deployment` performs deploy, acceptance, rollback and roll-forward with
the real API of both commits on a disposable PostgreSQL, through the HTTP interface, with control
restarts that separate restart effects from deployment effects. Its 14 checks are in the engineering
report. Value changes the candidate makes on purpose are listed in `DECLARED_CHANGES` and reported
separately; any other change to existing data fails `existing_data_unchanged_after_deploy`.

## A weakness this procedure does not remove

The service runs from a git checkout. A crash or reboot starts whatever that checkout holds, which is how
earlier uncommitted work went live on 2026-11-25. Until the unit points at a release directory, treat the
main checkout as production and develop in another worktree. Pinning the unit is a separate change to the
host and needs its own approval.
