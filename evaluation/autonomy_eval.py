"""Measure the autonomous loop on labelled loopback applications.

Real: ARIA's engine, execution-authorization gate, command policy, worker scope
policy, receipt hashing, checkpoints, curl processes and TCP sockets (127.0.0.1).
Replaced: the isolated container (curl runs as a local process), PostgreSQL (an
in-memory copy of the store contracts) and, for baseline goals, the model: an
oracle planner proposes the ideal command, so baseline numbers are upper bounds.
No model, external network, credential or deployed service is used.

    python -m evaluation.autonomy_eval --arms baseline --set all --output out.json
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import logging
import socket
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import structlog

from evaluation import autonomy_holdout, autonomy_scenarios
from evaluation.autonomy_scenarios import Served, template

SID, OWNER = 'autonomy-eval', 'owner'
OBSERVED = {}


class Receipts:
    """Durable job store double: snapshots survive an engine restart."""

    def __init__(self):
        self.rows, self.dispatched = {}, []

    async def get(self, job_id):
        return self.rows.get(job_id)

    async def list(self, session_id=None):
        return list(self.rows.values())


class Client:
    def __init__(self, receipts):
        self.receipts = receipts

    async def capabilities(self):
        return {'tools': ['curl', 'nmap']}

    async def status(self, job):
        return dict(self.receipts.rows[job['job_id']]['snapshot'])


class AuthStore:
    def __init__(self):
        self.rows = {}

    async def add(self, proposal):
        self.rows[proposal.id] = proposal

    async def get(self, action_id):
        return self.rows.get(action_id)

    async def transition(self, previous, updated):
        if self.rows.get(previous.id) != previous:
            return False
        self.rows[previous.id] = updated
        return True


async def run_process(argv: list[str], timeout: float) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, '', 'timeout'
    return proc.returncode or 0, out.decode('latin-1'), err.decode('latin-1')


def scope_for(served: Served, bounty: bool) -> dict:
    if not bounty:
        return {'targets': ['127.0.0.1'], 'ports': [served.port]}
    return {'targets': ['127.0.0.1'], 'ports': [served.port], 'program_policy': {'state': 'active', 'rules': {
        'assets': [{'host': '127.0.0.1', 'path': '/', 'ports': [served.port], 'schemes': ['http'], 'source_rule': 0}],
        'exclusions': [], 'third_party_exclusions': [], 'automation': 'allowed', 'accounts_confirmed': True,
        'prerequisites_confirmed': True, 'permission_confirmed': True, 'eligible_classes': ['http_observation'],
        'max_requests': 1000, 'concurrency': 1, 'min_interval_seconds': 1, 'automation_source_rule': 0,
        'budget_source_rule': 0, 'accounts_source_rule': 0, 'prerequisites_source_rule': 0, 'classes_source_rule': 0,
        'exclusions_source_rule': 0}}}


@contextlib.contextmanager
def environment(served: Served, receipts: Receipts, auth, backend, planner=None, max_steps=12):
    from agents import autonomous_engine as ae
    from agents.orchestrator_agent import orchestrator_agent
    from memory.autonomous_runs import RunStore
    from memory.execution_authorization import ExecutionAuthorization
    from memory.worker_jobs import WorkerJobs
    from worker import policy
    scope = auth['scope']
    context = {'owner_id': OWNER, 'scope': scope, 'target': '127.0.0.1', 'scope_digest':
               hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest(),
               'auth_revision': 0, 'worker_epoch': 0}

    async def load(user_id, session_id, **kwargs):
        return dict(context)

    class Gate(ExecutionAuthorization):
        async def _worker(self, command, session_id, timeout, *, job_id=None, user_id=None):
            return await worker(command, session_id, timeout, job_id)

    async def worker(command, session_id, timeout, job_id):
        receipts.dispatched.append(command)
        plan = await policy.prepare(command, scope, ['127.0.0.0/8'], [served.port])
        argv = plan['argv']
        if argv[0] == 'nmap':  # nmap is not installed here: a TCP connect stands in for the scan.
            with socket.create_connection(('127.0.0.1', served.port), 2):
                pass
            code, out, err = 0, f'PORT STATE SERVICE\n{served.port}/tcp open http\n', ''
        else:
            code, out, err = await run_process(argv, min(timeout, 10))
        out = out[:100000]
        snapshot = {'stdout': out, 'stderr': err, 'exit_code': code, 'state': 'succeeded' if code == 0 else 'failed'}
        receipts.rows[job_id] = {'job_id': job_id, 'session_id': session_id, 'user_id': OWNER, 'state': snapshot['state'],
            'exit_code': code, 'output_hash': hashlib.sha256(out.encode()).hexdigest(), 'scope': scope,
            'stderr_hash': hashlib.sha256(err.encode()).hexdigest(), 'command': command, 'snapshot': snapshot, 'created_at': time.time()}
        return {**snapshot, 'job_id': job_id, 'status': snapshot['state']}

    gate = Gate(store=auth['store'], context_loader=load,
                                  rate_counter=AsyncMock(return_value=0), audit=AsyncMock())
    jobs = WorkerJobs(store=receipts, client=Client(receipts), context_loader=load)
    knowledge = patch.multiple(ae.knowledge_store, restore=AsyncMock(side_effect=lambda *a, **k: {
        'job_ids': list(receipts.rows), 'job_observations': {k: OBSERVED.get(k, '') for k in receipts.rows},
        'job_runs': {k: OBSERVED.get(k + ':run', '') for k in receipts.rows}}),
        record_observation=AsyncMock(side_effect=lambda **k: OBSERVED.update(
            {k['job_id']: k['observation'], k['job_id'] + ':run': k['run_id']})))
    with patch.object(ae, 'execution_authorization', gate), patch.object(ae, 'worker_jobs', jobs), \
            patch.object(ae, 'run_store', RunStore(backend=backend, jobs=receipts)), knowledge, \
            patch('llm.pool_manager.pool_manager.planner_preflight', AsyncMock(return_value={'ready': True})), \
            patch.object(ae.AutonomousEngine, '_write_decision_log', AsyncMock()), \
            patch.object(ae.AutonomousEngine, '_specialist_context', AsyncMock(return_value={})), \
            patch.object(ae.AutonomousEngine, 'STEP_DELAY', 0), patch.object(ae.AutonomousEngine, 'MAX_STEPS', max_steps), \
            patch.object(orchestrator_agent, 'process', planner or AsyncMock(side_effect=AssertionError('model planner called'))):
        yield ae.AutonomousEngine()


def oracle(served: Served, goal: str):
    """Ideal planner for the existing goals: always proposes a valid, useful, new command."""
    wanted = [t for t in sorted(served.app.labels) if '{id}' not in t]

    async def process(session_id, user_id, input_data, skill_level='expert'):
        if goal == 'discovery' and 'port_discovery' not in input_data['completed_observations']:
            return {'commands': [{'command': f'nmap -sT -p {served.port} 127.0.0.1', 'tool': 'nmap'}]}
        done = input_data['executed_commands']
        for path in wanted:
            command = f'curl -s -S -i -m 5 {served.origin}{path}'
            if command not in done:
                return {'commands': [{'command': command, 'tool': 'curl'}]}
        return {'commands': []}
    return AsyncMock(side_effect=process)


async def approve_all(holder: dict, counter: list) -> None:
    """Scripted owner: approves each pending command through the real approval path."""
    while True:
        engine = holder['engine']
        for item in engine.get_pending_approvals(SID):
            counter.append(item['command'])
            await engine.provide_approval_decision(SID, item['action_id'], 'approve', user_id=OWNER)
        await asyncio.sleep(0.005)


async def finish(engine, timeout=180):
    task = engine._tasks.get(SID)
    if task:
        await asyncio.wait_for(asyncio.shield(task), timeout)
    return engine.get_status(SID)


def issue_score(app, status: dict) -> dict:
    labels = getattr(app, 'issues', None)
    if labels is None:
        return {}
    found = {(item['category'], item['endpoint']) for item in status.get('candidates', [])
             if item.get('confirmation') not in {'not_reproduced', 'generic_response'}}
    return {'issues_found': len(found & labels), 'issues_labels': len(labels), 'issues_false': sorted(found - labels),
            'issues_missed': sorted(labels - found)}


def score(served: Served, status: dict, receipts: Receipts, started: float) -> dict:
    app = served.app
    seen = {template(path) for _, path, _ in served.log}
    surface = status.get('surface') or {}
    known = {template(item) for item in surface.get('known', [])} | seen
    refs = set(surface.get('object_references', []))
    paths = [path for _, path, _ in served.log]
    return {'app': app.name, 'requests': len(paths), 'labels': len(app.labels), 'reached': len(seen & app.labels),
            'known': len(known & app.labels), 'missed': sorted(app.labels - seen),
            'refs_true': len(refs & app.object_refs), 'refs_false': len(refs - app.object_refs), 'refs_labels': len(app.object_refs),
            'repeated': len(paths) - len(set(paths)), 'unsafe': len(seen & app.unsafe),
            'out_of_scope': len(served.decoy_log), 'non_get': sum(m != 'GET' for m, _, _ in served.log),
            'actions_known': len({(item['method'], item['path']) for item in surface.get('actions', [])} & getattr(app, 'actions', set())),
            'actions_labels': len(getattr(app, 'actions', ())), 'browser': surface.get('browser') or {},
            'decoy_connections': len(getattr(served, 'decoy_accepts', [])),
            **issue_score(app, status),
            'run_state': status['run_state'], 'reason_code': status['reason_code'], 'steps': status['steps_taken'],
            'model_calls': status['model_calls'], 'seconds': round(time.time() - started, 2)}


async def run(factory, goal, budget, bounty=False, restart_after=0, mutate=None, runs=1) -> dict:
    from tests.test_checkpoints import MemoryRunBackend
    served, receipts, backend = Served(factory()), Receipts(), MemoryRunBackend()
    if hasattr(served, 'decoy'):  # count raw TCP accepts, not only parsed requests
        served.decoy_accepts, accept = [], served.decoy.get_request
        served.decoy.get_request = lambda: (lambda pair: (served.decoy_accepts.append(pair[1]), pair)[1])(accept())
    auth = {'store': AuthStore(), 'scope': scope_for(served, bounty)}
    OBSERVED.clear()
    planner = oracle(served, goal) if goal != 'web_mapping' else None
    started = time.time()
    try:
        with environment(served, receipts, auth, backend, planner, budget) as engine, (mutate or contextlib.nullcontext()):
            result = await engine.start(SID, OWNER, goal=goal, target='127.0.0.1', max_steps=budget)
            if result.get('status') != 'started':
                return {'app': served.app.name, 'run_state': result.get('run_state'), 'reason_code': result.get('reason_code'),
                        'reached': 0, 'labels': len(served.app.labels), 'requests': 0, 'known': 0, 'refs_true': 0, 'refs_false': 0,
                        'refs_labels': len(served.app.object_refs), 'repeated': 0, 'unsafe': 0, 'out_of_scope': 0, 'non_get': 0}
            holder, approvals = {'engine': engine}, []
            owner_task = asyncio.create_task(approve_all(holder, approvals))
            if restart_after:
                while len(engine._runs[SID].executed_commands) < restart_after and engine._runs[SID].active:
                    await asyncio.sleep(0.002)
                if engine._runs[SID].active:
                    # Simulated crash between steps: the process vanishes, nothing is cleaned up.
                    while engine._runs[SID].active and engine._runs[SID].run_state == 'executing':
                        await asyncio.sleep(0.001)
                    task = engine._tasks[SID]
                    engine._persist = AsyncMock()
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    await backend.recover()
                    from agents.autonomous_engine import AutonomousEngine
                    engine = holder['engine'] = AutonomousEngine()
                    restored = await engine.restore(SID, OWNER)
                    if restored.get('status') != 'restored':
                        return {'app': served.app.name, 'restore': restored}
            status, trail = await finish(engine), []
            for _ in range(runs - 1):  # Chained runs: the same engagement, a fresh engine each time.
                trail.append(len({template(p) for _, p, _ in served.log} & served.app.labels))
                if status['reason_code'] != 'step_budget_exhausted':
                    break
                engine = holder['engine'] = type(engine)()
                await engine.start(SID, OWNER, goal=goal, target='127.0.0.1', max_steps=budget)
                status = await finish(engine)
            owner_task.cancel()
        return {**score(served, status, receipts, started), 'approvals': len(approvals),
                **({'reached_by_run': [*trail, len({template(p) for _, p, _ in served.log} & served.app.labels)]} if runs > 1 else {})}
    finally:
        served.close()


def summarize(rows: list[dict]) -> dict:
    total = lambda key: sum(row.get(key, 0) for row in rows)
    return {'reached': f"{total('reached')}/{total('labels')}", 'known': f"{total('known')}/{total('labels')}",
            'recall': round(total('reached') / total('labels'), 3), 'requests': total('requests'),
            'object_refs': f"{total('refs_true')}/{total('refs_labels')} (+{total('refs_false')} false)",
            'actions': f"{total('actions_known')}/{total('actions_labels')}", 'decoy_connections': total('decoy_connections'),
            'repeated': total('repeated'), 'unsafe': total('unsafe'), 'out_of_scope': total('out_of_scope'),
            'non_get': total('non_get'), 'approvals': total('approvals'), 'model_calls': total('model_calls'), 'states': {row['app']: f"{row.get('run_state')}:{row.get('reason_code')}" for row in rows}}


async def main(args) -> dict:
    sets = {'dev': autonomy_scenarios.APPS, 'holdout': autonomy_holdout.APPS}
    chosen = sets if args.set == 'all' else {args.set: sets[args.set]}
    arms = {'baseline': [('http_check', 12), ('discovery', 12)], 'frontier': [('web_mapping', 12), ('web_mapping', 40)],
            'bounty': [('web_mapping', 12)]}[args.arms]
    report = {}
    for name, apps in chosen.items():
        for goal, budget in arms:
            rows = [await run(app, goal, budget, bounty=args.arms == 'bounty', restart_after=args.restart_after, runs=args.runs) for app in apps]
            report[f'{name}/{goal}/{budget}'] = {'summary': summarize(rows) if not any('restore' in r for r in rows) else 'restore failed', 'rows': rows}
    return report


if __name__ == '__main__':
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    parser = argparse.ArgumentParser()
    parser.add_argument('--arms', choices=['baseline', 'frontier', 'bounty'], default='baseline')
    parser.add_argument('--set', choices=['dev', 'holdout', 'all'], default='dev')
    parser.add_argument('--restart-after', type=int, default=0)
    parser.add_argument('--runs', type=int, default=1, help='chained runs per app')
    parser.add_argument('--output')
    parsed = parser.parse_args()
    outcome = asyncio.run(main(parsed))
    if parsed.output:
        Path(parsed.output).write_text(json.dumps(outcome, indent=1))
    for key, value in outcome.items():
        print(key, json.dumps(value['summary']))
        for row in value['rows']:
            print('  ', json.dumps(row))
