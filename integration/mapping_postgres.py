"""Web-mapping acceptance: real SQL, real worker service, killed API processes.

Real: PostgreSQL 16.6 (fresh rootless Podman container, removed afterwards), Alembic schema,
authorization journal, job ledger, knowledge ledger, checkpoints, campaign supervisor, the
worker's HTTP API, admission rules, policy and job store, curl, and a live loopback target.
Replaced: the job container (curl runs as a local process) and the human (a scripted owner
answers each approval through the real approval path). No model, external network, deployed
service or owner database is used. API processes are ended with SIGKILL.

    python -m integration.mapping_postgres
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PODMAN, IMAGE = '/usr/bin/podman', 'docker.io/library/postgres:16.6'
ROLE, OUT = 'aria_fixture', Path('.local-lab/mapping-postgres')
STATEMENT = 'The owner operates this loopback fixture and authorizes testing of it.'


# ── Target ────────────────────────────────────────────────────────────────
def page(*links):
    return 200, ''.join(f'<a href="{link}">x</a>' for link in links)


def site():
    routes = {'/': page(*[f'/s{n}x' for n in range(8)], '/logout', 'http://127.0.0.1:9/out')}
    for n in range(8):
        routes[f'/s{n}x'] = page(f'/s{n}x/a', f'/s{n}x/b')
        routes[f'/s{n}x/a'] = routes[f'/s{n}x/b'] = page()
    return routes


PRIVATE = 'ana.lopez@private-fixture.test'


def issues():
    return {'/': page('/api/v1/customers/5', '/api/v1/orders', '/api/v1/invoices', '/api/v1/products/2', '/orders/5/cancel', '/admin/jobs', '/err'),
            '/api/v1/customers/5': (200, json.dumps({'id': 5, 'lastName': 'Lopez', 'email': PRIVATE})),
            '/api/v1/orders': (401, '{}'), '/api/v1/invoices': (403, '{}'), '/api/v1/products/2': (200, '{"name":"Boots"}'),
            '/admin/jobs': (200, '<form method="post"><button>Run</button></form>'),
            '/err': (500, 'SQLSTATE[42000]: near internal_table')}


class Target:
    def __init__(self, routes):
        self.log, self.routes, outer = [], routes, self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.log.append((self.command, self.path, time.time()))
                reply = outer.routes.get(self.path, (404, 'missing'))
                if reply == 'slow':
                    time.sleep(6)
                    reply = page('/after-slow')
                status, body = reply
                self.send_response(status)
                self.send_header('Content-Type', 'application/json' if body[:1] in '{[' and body else 'text/html')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body.encode())
                except OSError:
                    pass
            do_HEAD = do_POST = do_PUT = do_DELETE = do_GET
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.handle_error = lambda *args: None
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def paths(self):
        return [path for _, path, _ in self.log]

    def repeated(self):
        paths = self.paths()
        return sorted({path for path in paths if paths.count(path) > 1})


# ── Worker process ────────────────────────────────────────────────────────
class ProcessRuntime:
    """Stands in for the job container: runs the policy-prepared argv as a local process."""

    def __init__(self):
        self.jobs = {}

    async def create(self, job):
        self.jobs[job['job_id']] = [job['plan']['argv'], None, None]

    async def start(self, job):
        entry = self.jobs[job['job_id']]
        entry[1] = await asyncio.create_subprocess_exec(*entry[0], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        entry[2] = asyncio.create_task(entry[1].communicate())

    async def inspect(self, job):
        entry = self.jobs.get(job['job_id'])
        if entry is None:
            return None
        if not entry[2].done():
            return {'Running': True, 'Status': 'running'}
        return {'Running': False, 'Status': 'exited', 'ExitCode': entry[1].returncode}

    async def stop(self, job):
        entry = self.jobs.pop(job['job_id'], None)
        if entry and entry[1] and entry[1].returncode is None:
            entry[1].kill()
            await entry[1].wait()
        return True

    async def output(self, job):
        out, err = await self.jobs[job['job_id']][2]
        return out.decode('utf-8', 'replace')[:100000], err.decode('utf-8', 'replace')[:10000]


async def worker_phase() -> None:
    import uvicorn
    from worker.app import create_app
    from worker.service import WorkerService
    from worker.store import JobStore
    store = JobStore(os.environ['WORKER_DATABASE_URL'])
    await store.open()
    service = WorkerService(store, ProcessRuntime(), ['127.0.0.0/8'], json.loads(os.environ['FIXTURE_PORTS']))
    await service.recover()  # as the worker does at startup: cancel, never resume
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', int(os.environ['WORKER_PORT'])))
    server = uvicorn.Server(uvicorn.Config(create_app(service, os.environ['KALI_AGENT_TOKEN']), loop='none', log_level='error'))
    print('READY', flush=True)
    await server.serve(sockets=[sock])


# ── API-side phases ───────────────────────────────────────────────────────
async def seed_phase() -> dict:
    from alembic import command as alembic
    from alembic.config import Config
    from memory.database_models import PentestSession, User, async_session
    from memory.engagement_profiles import BugBountyProfile, PrivateLabProfile, ProfileUpdate, profile_store
    await asyncio.to_thread(alembic.upgrade, Config('alembic.ini'), 'head')
    owner, plan = os.environ['FIXTURE_OWNER'], json.loads(os.environ['FIXTURE_SESSIONS'])
    async with async_session() as db:
        db.add(User(id=owner, username='map-' + owner[:8], password_hash='unused'))
        await db.flush()
        for name, (sid, port) in plan.items():
            scope = {'targets': ['127.0.0.1'], 'ports': [port]}
            if name == 'bounty':
                asset = lambda path: {'host': '127.0.0.1', 'path': path, 'ports': [port], 'schemes': ['http'], 'source_rule': 0}
                scope = {'targets': ['127.0.0.1'], 'exclusions': [], 'program_policy': {'state': 'active', 'snapshot_id': 'snapshot',
                    'review_id': 'review', 'content_sha256': 'c' * 64, 'activation_id': 'activation', 'rules': {
                    'assets': [asset('/')], 'exclusions': [asset('/private')], 'third_party_exclusions': [], 'automation': 'allowed',
                    'accounts_confirmed': True, 'prerequisites_confirmed': True, 'permission_confirmed': True,
                    'eligible_classes': ['http_observation'], 'max_requests': 50, 'concurrency': 1, 'min_interval_seconds': 1,
                    **{key + '_source_rule': 0 for key in ('automation', 'budget', 'accounts', 'prerequisites', 'classes', 'exclusions')}}}}
            db.add(PentestSession(id=sid, user_id=owner, target='127.0.0.1', status='active', scope=scope))
        await db.commit()
    common = {'targets': ['127.0.0.1'], 'permitted_capabilities': ['curl']}
    for name, (sid, port) in plan.items():
        profile = (BugBountyProfile(**common, exclusions_reviewed=True, program_snapshot_id='snapshot', testing_restrictions=STATEMENT)
                   if name == 'bounty' else
                   PrivateLabProfile(**common, ports=[port], inventory=['127.0.0.1'], approval='sensitive', ownership_statement=STATEMENT,
                                     isolation={'network_isolated': True, 'description': 'Loopback fixture'}))
        await profile_store.update(sid, owner, ProfileUpdate(expected_revision=0, reason='Fixture authorization', profile=profile))
    return {'seeded': sorted(plan)}


async def startup() -> dict:
    """The reconciliation the API performs at startup, in its order."""
    from memory.autonomous_runs import run_store
    from memory.worker_jobs import worker_jobs
    cancelled = await worker_jobs.recover()
    return {'jobs_reconciled': len(cancelled), 'runs_recovered': await run_store.recover() or 0}


async def drive(engine, sid, owner, hold_after=None) -> int:
    """Approve each proposal; stop answering after `hold_after` so the parent can kill this process."""
    approved = 0
    while engine._runs[sid].active:
        for item in engine.get_pending_approvals(sid):
            if hold_after is not None and approved >= hold_after:
                print('READY', flush=True)
                await asyncio.sleep(3600)
            answer = await engine.provide_approval_decision(sid, item['action_id'], 'approve', user_id=owner)
            approved += answer.get('status') == 'recorded'
        await asyncio.sleep(0.02)
    task = engine._tasks.get(sid)
    if task:
        await asyncio.gather(task, return_exceptions=True)
    return approved


def brief(status) -> dict:
    surface = status.get('surface') or {}
    return {'run_state': status['run_state'], 'reason_code': status['reason_code'], 'steps': status['steps_taken'],
            'successful': status['successful_steps'], 'model_calls': status['model_calls'],
            'receipts': len(status['evidence_job_ids']), 'prior_receipts': surface.get('prior_receipts'),
            'known': sorted(surface.get('known', [])), 'pending': surface.get('pending'), 'denied': surface.get('denied'),
            'actions': surface.get('actions'), 'candidates': [[c['category'], c['endpoint']] for c in status.get('candidates', [])],
            'confirmations': [[c['category'], c['confirmation']] for c in status.get('candidates', [])],
            'candidate_record': status.get('candidate_record')}


async def run_phase(sid, owner, hold_after, runs) -> dict:
    from agents.autonomous_engine import AutonomousEngine
    result = {'startup': await startup(), 'runs': [], 'approvals': 0}
    engine = AutonomousEngine()
    if os.environ.get('FIXTURE_RESTORE') == '1':
        restored = await engine.restore(sid, owner)
        result['restore'] = {key: restored.get(key) for key in ('status', 'reason_code', 'reason', 'steps_taken')}
        if restored.get('status') == 'restored':
            result['approvals'] += await drive(engine, sid, owner, hold_after)
            result['runs'].append(brief(engine.get_status(sid)))
    for _ in range(runs):
        if result['runs'] and result['runs'][-1]['reason_code'] != 'step_budget_exhausted':
            break
        started = await engine.start(sid, owner, goal='web_mapping', target='127.0.0.1', max_steps=12)
        if started.get('status') != 'started':
            result['runs'].append({'not_started': started.get('reason_code')})
            break
        result['approvals'] += await drive(engine, sid, owner, hold_after)
        result['runs'].append(brief(engine.get_status(sid)))
    return result


async def campaign_phase(sid, owner, hold_after) -> dict:
    from datetime import datetime, timezone
    from agents.autonomous_engine import autonomous_engine as engine
    from memory.campaign_store import CampaignBudget, CampaignSchedule, CampaignSpec, campaign_store
    from memory.execution_authorization import authoritative_context
    from orchestrator.campaign_supervisor import CampaignSupervisor
    await startup()
    supervisor = CampaignSupervisor()
    row = await campaign_store.latest_for_session(sid)
    if row is None:
        context = await authoritative_context(owner, sid)
        today = datetime.now(timezone.utc).weekday()
        await supervisor.create(CampaignSpec(
            session_id=sid, owner_id=owner, goal='web_mapping', target='127.0.0.1', max_steps=6,
            schedule=CampaignSchedule(timezone='UTC', weekdays=[today], window_start='00:00', window_end='23:59'),
            budget=CampaignBudget(max_runs=8), scope_digest=context['scope_digest'],
            auth_revision=context['auth_revision'], worker_epoch=context['worker_epoch'], required_tools=['curl']))
    else:
        while True:  # the dead supervisor's lease must expire first
            await supervisor.recover()
            row = await campaign_store.latest_for_session(sid)
            if row['state'] == 'scheduled':
                break
            await asyncio.sleep(1)
    approved, seen, deadline = 0, [], time.monotonic() + 150
    while time.monotonic() < deadline:
        await supervisor.tick()
        row = await campaign_store.latest_for_session(sid)
        if not seen or seen[-1] != row['state'] + ':' + row['reason_code']:
            seen.append(row['state'] + ':' + row['reason_code'])
        if row['state'] in {'completed', 'failed', 'cancelled'}:
            break
        for item in engine.get_pending_approvals(sid):
            if hold_after is not None and approved >= hold_after:
                print('READY', flush=True)
                await asyncio.sleep(3600)
            answer = await engine.provide_approval_decision(sid, item['action_id'], 'approve', user_id=owner)
            approved += answer.get('status') == 'recorded'
        await asyncio.sleep(0.05)
    return {'state': row['state'], 'reason_code': row['reason_code'], 'runs_completed': row['usage']['runs_completed'],
            'max_runs': row['budget']['max_runs'], 'approvals': approved, 'transitions': seen,
            'run': brief(engine.get_status(sid)) if engine.get_status(sid).get('run_id') else None,
            'calls': row['usage']['calls']}


async def audit_phase(sid) -> dict:
    """Every dispatched job has one consumed, human-approved authorization and one receipt."""
    from sqlalchemy import select
    from memory.database_models import DecisionLog, async_session
    async with async_session() as db:
        rows = (await db.execute(select(DecisionLog).where(DecisionLog.session_id == sid))).scalars().all()
    kind = lambda name: [row.metadata_ for row in rows if row.decision_type == name]
    jobs, authorizations = kind('worker_job'), {item['id']: item for item in kind('execution_authorization')}
    consumed = {key for key, item in authorizations.items() if item['status'] == 'consumed'}
    return {'jobs': len(jobs), 'states': sorted({job['state'] for job in jobs}),
            'every_job_has_one_consumed_authorization': all(job['job_id'] in consumed for job in jobs)
            and len({job['job_id'] for job in jobs}) == len(jobs),
            'every_consumed_command_was_human_approved': all(authorizations[key]['approver_id'] for key in consumed),
            'commands_unique': len({authorizations[job['job_id']]['command'] for job in jobs if job['state'] == 'succeeded'})
            == sum(job['state'] == 'succeeded' for job in jobs),
            'observations': sum(row.decision_type == 'knowledge_observation' for row in rows),
            **await research_view(sid)}


async def research_view(sid) -> dict:
    from sqlalchemy import text
    from memory.database_models import async_session
    from memory.team_tasks import team_store
    ledger = await team_store.view(sid, os.environ['FIXTURE_OWNER'])
    reasoning = next(iter(ledger.get('investigation_reasoning', [])), {}).get('state', {})
    copies = {}
    async with async_session() as db:  # no table may hold a private response value
        tables = (await db.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).scalars().all()
        for table in tables:
            count = (await db.execute(text(f'SELECT count(*) FROM "{table}" AS t WHERE t::text LIKE :needle'), {'needle': f'%{PRIVATE}%'})).scalar()
            if count:
                copies[table] = count
    return {'research': sorted([row['title'], row['state'], row['vulnerability_class'], len(row['supporting_evidence']), row['finding_id'], row['id']]
                               for row in ledger.get('research_hypotheses', [])),
            'findings': len(ledger.get('verification_findings', [])), 'tables_scanned': len(tables), 'private_value_copies': copies,
            'reasoning_facts': sorted(item['summary'] for item in reasoning.get('observations', {}).values()),
            'reasoning_hypotheses': len(reasoning.get('hypotheses', {}))}


# ── Parent ────────────────────────────────────────────────────────────────
def podman(*args, env=None):
    return subprocess.run([PODMAN, *args], check=True, capture_output=True, text=True, env=env)


class Fixture:
    def __init__(self, env):
        self.env = env

    def spawn(self, phase, **extra):
        return subprocess.Popen([sys.executable, '-m', 'integration.mapping_postgres', '--phase', phase],
                                env={**self.env, **{key: str(value) for key, value in extra.items()}},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def call(self, phase, timeout=240, **extra):
        process = self.spawn(phase, **extra)
        out, err = process.communicate(timeout=timeout)
        if process.returncode:
            raise RuntimeError(f'{phase} failed: {out[-600:]}{err[-2500:]}')
        return json.loads(out.strip().splitlines()[-1])

    def kill_when(self, process, ready):
        """SIGKILL once `ready` is true; nothing in the process can clean up."""
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not ready():
            if process.poll() is not None:
                raise RuntimeError('process ended early: ' + process.stderr.read()[-2500:])
            time.sleep(0.02)
        process.send_signal(signal.SIGKILL)
        process.wait()
        return process.returncode


def line_flag(process):
    flag = threading.Event()

    def read():
        for line in process.stdout:
            if line.strip() == 'READY':
                flag.set()
    threading.Thread(target=read, daemon=True).start()
    return flag


def main() -> None:
    from cryptography.fernet import Fernet
    OUT.mkdir(parents=True, exist_ok=True)
    name, password, started = 'aria-map-db-' + uuid.uuid4().hex[:10], secrets.token_hex(20), time.perf_counter()
    whole, killed, inflight, chained = Target(site()), Target(site()), Target({**site(), '/s3x': 'slow', '/after-slow': page()}), Target(site())
    bounty = Target({'/': page('/a', '/b', '/private/x', '/logout'), '/a': page('/c'), '/b': page(), '/c': page('/boom'),
                     '/boom': (500, 'broken'), '/private/x': page()})
    flawed = Target(issues())
    targets = {'whole': whole, 'killed': killed, 'inflight': inflight, 'campaign': chained, 'bounty': bounty, 'issues': flawed}
    sessions = {key: (str(uuid.uuid4()), target.port) for key, target in targets.items()}
    podman('run', '--detach', '--rm', '--pull=never', '--name', name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}',
           '-e', 'POSTGRES_PASSWORD', '-e', 'POSTGRES_DB=aria_mapping_test', IMAGE, env={**os.environ, 'POSTGRES_PASSWORD': password})
    worker, result = None, {'fixture': f'Fresh rootless Podman {IMAGE}; real worker service; curl as a local process'}
    try:
        port = int(podman('port', name, '5432/tcp').stdout.strip().splitlines()[0].split(':')[-1])
        for _ in range(80):
            if subprocess.run([PODMAN, 'exec', name, 'pg_isready', '-U', ROLE, '-d', 'aria_mapping_test'], capture_output=True).returncode == 0:
                break
            time.sleep(0.5)
        for _ in range(40):  # the image restarts its server once after initialization
            time.sleep(0.5)
            if subprocess.run([PODMAN, 'exec', name, 'createdb', '-U', ROLE, 'aria_worker_test'], capture_output=True).returncode == 0:
                break
        else:
            raise RuntimeError('disposable database did not become ready')
        time.sleep(1)
        subprocess.run([PODMAN, 'exec', '-i', name, 'psql', '-q', '-v', 'ON_ERROR_STOP=1', '-U', ROLE, '-d', 'aria_worker_test'],
                       input=Path('worker/schema.sql').read_text(), text=True, check=True, capture_output=True)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            worker_port = probe.getsockname()[1]
        url = lambda db: f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{port}/{db}'
        owner = str(uuid.uuid4())
        fixture = Fixture({**os.environ, 'DATABASE_URL': url('aria_mapping_test'), 'WORKER_DATABASE_URL': url('aria_worker_test'),
            'REDIS_URL': 'redis://127.0.0.1:1/0', 'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(),
            'KALI_AGENT_TOKEN': secrets.token_hex(32), 'KALI_AGENT_URL': f'http://127.0.0.1:{worker_port}', 'KALI_WORKER_PROTOCOL': 'jobs-v1',
            'WORKER_PORT': str(worker_port), 'LLM_ROUTING': 'local', 'AUTO_RISK_THRESHOLD': 'green_only', 'AUTONOMOUS_MAX_STEPS': '12',
            'AUTONOMOUS_STEP_DELAY_SECONDS': '0.05', 'BROWSER_DISCOVERY_ENABLED': 'false', 'CAMPAIGN_RETRY_BASE_SECONDS': '1',
            'CAMPAIGN_RETRY_MAX_SECONDS': '2', 'CAMPAIGN_LEASE_SECONDS': '15', 'CAMPAIGN_TICK_SECONDS': '1',
            'FIXTURE_OWNER': owner, 'FIXTURE_SESSIONS': json.dumps(sessions), 'FIXTURE_PORTS': json.dumps([t.port for t in targets.values()])})
        worker = fixture.spawn('worker')
        line_flag(worker).wait(30)
        result['seed'] = fixture.call('seed')
        sid = lambda key: sessions[key][0]

        # 1. Reference: the same site mapped without interruption.
        result['whole'] = fixture.call('run', FIXTURE_SID=sid('whole'), FIXTURE_RUNS=4)
        # 2. SIGKILL while an approval is pending, then restart, restore and continue.
        victim = fixture.spawn('run', FIXTURE_SID=sid('killed'), FIXTURE_RUNS=1, FIXTURE_HOLD=5)
        flag = line_flag(victim)
        result['kill_pending'] = {'returncode': fixture.kill_when(victim, flag.is_set), 'requests_before': len(killed.log)}
        result['restored'] = fixture.call('run', FIXTURE_SID=sid('killed'), FIXTURE_RUNS=4, FIXTURE_RESTORE=1)
        # 3. SIGKILL while the target is still answering: the outcome is unknown and must not be replayed.
        victim = fixture.spawn('run', FIXTURE_SID=sid('inflight'), FIXTURE_RUNS=1)
        line_flag(victim)
        result['kill_inflight'] = {'returncode': fixture.kill_when(victim, lambda: '/s3x' in inflight.paths())}
        before = len(inflight.log)
        time.sleep(1)
        result['uncertain'] = fixture.call('run', FIXTURE_SID=sid('inflight'), FIXTURE_RUNS=0, FIXTURE_RESTORE=1)
        result['uncertain']['requests_sent_by_restore'] = len(inflight.log) - before
        result['new_run'] = fixture.call('run', FIXTURE_SID=sid('inflight'), FIXTURE_RUNS=4)
        # 4. Chained campaign across a killed supervisor.
        victim = fixture.spawn('campaign', FIXTURE_SID=sid('campaign'), FIXTURE_HOLD=9)
        flag = line_flag(victim)
        result['kill_campaign'] = {'returncode': fixture.kill_when(victim, flag.is_set), 'requests_before': len(chained.log)}
        result['campaign'] = fixture.call('campaign', FIXTURE_SID=sid('campaign'))
        # 5. Bug Bounty profile: pacing, exclusion and the permanent stop after a server error.
        result['bounty'] = fixture.call('run', FIXTURE_SID=sid('bounty'), FIXTURE_RUNS=1)
        before = len(bounty.log)
        result['bounty_again'] = fixture.call('run', FIXTURE_SID=sid('bounty'), FIXTURE_RUNS=1)
        result['bounty_again']['requests_sent'] = len(bounty.log) - before
        # 6. Candidates: recorded once, unverified, unchanged by another run, and without private values.
        result['issues'] = fixture.call('run', FIXTURE_SID=sid('issues'), FIXTURE_RUNS=3)
        result['issues_audit'] = fixture.call('audit', FIXTURE_SID=sid('issues'))
        before = len(flawed.log)
        result['issues_again'] = fixture.call('run', FIXTURE_SID=sid('issues'), FIXTURE_RUNS=1)
        result['issues_again']['requests_sent'] = len(flawed.log) - before
        result['issues_audit_again'] = fixture.call('audit', FIXTURE_SID=sid('issues'))
        times = [stamp for _, _, stamp in bounty.log]
        result['bounty']['smallest_interval_s'] = round(min(b - a for a, b in zip(times, times[1:])), 3)
        result['audit'] = {key: fixture.call('audit', FIXTURE_SID=sid(key)) for key in targets}
        result['targets'] = {key: {'requests': len(t.log), 'repeated': t.repeated(), 'methods': sorted({m for m, _, _ in t.log}),
                                   'forbidden': sorted({p for p in t.paths() if 'logout' in p or 'private' in p})} for key, t in targets.items()}
        result['bounty']['paths'] = bounty.paths()
    finally:
        if worker:
            worker.terminate()
            worker.wait(timeout=20)
        podman('stop', '-t', '2', name)
    result['elapsed_s'] = round(time.perf_counter() - started, 1)
    (OUT / 'result.json').write_text(json.dumps(result, indent=1, default=str) + '\n')
    print(json.dumps(result, indent=1, default=str))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--phase', choices=['worker', 'seed', 'run', 'campaign', 'audit'])
    phase = parser.parse_args().phase
    if phase is None:
        main()
    elif phase == 'worker':
        asyncio.run(worker_phase())
    else:
        import logging
        import structlog
        structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
        identity, hold = os.environ.get('FIXTURE_SID', ''), os.environ.get('FIXTURE_HOLD')
        hold = int(hold) if hold else None
        work = {'seed': seed_phase, 'audit': lambda: audit_phase(identity),
                'run': lambda: run_phase(identity, os.environ['FIXTURE_OWNER'], hold, int(os.environ['FIXTURE_RUNS'])),
                'campaign': lambda: campaign_phase(identity, os.environ['FIXTURE_OWNER'], hold)}[phase]
        print(json.dumps(asyncio.run(work()), default=str), flush=True)
