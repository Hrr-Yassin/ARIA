"""Long-running reliability of autonomous mapping on real services under random failures.

One long-lived API process, the real worker HTTP service and a fresh PostgreSQL 16.6 run
mapping after mapping on loopback targets. The harness kills the API, the worker or both with
SIGKILL at random times and sometimes restarts PostgreSQL, then lets ARIA recover and checks:

- no request outside scope, no method but GET, no excluded or state-changing path;
- a request is repeated only when its first outcome was unknown (at most one per kill);
- every reachable page is mapped in the end;
- every dispatched job has one consumed, human-approved authorization.

Memory, open files and tasks of the API are sampled each cycle. The container, the human and the
service managers (which restart a process that ended) are simulated, as in integration.mapping_postgres.

Each cycle records how it recovered: uninterrupted, resumed by restoring its checkpoint, restarted as
a new run after a restore was refused, or stuck. The same file, seed and kinds can be run in a tree
with older product code, for a paired comparison.

    python -m integration.mapping_soak --minutes 100 --seed 1
    python -m integration.mapping_soak --minutes 30 --seed 5 --kinds both database
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from integration.mapping_postgres import IMAGE, OUT, PODMAN, ROLE, Target, page

POOL = 6


# ── API process: one command per line on stdin, one JSON answer per line on stdout ──
async def serve() -> None:
    import logging
    import structlog
    # Answers use stdout; with SOAK_LOG set, warnings go to that file for diagnosis.
    level = logging.WARNING if os.environ.get('SOAK_LOG') else logging.CRITICAL
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(level), logger_factory=structlog.PrintLoggerFactory(sys.stderr))
    from agents.autonomous_engine import AutonomousEngine
    from integration.mapping_postgres import audit_phase, brief, drive, startup
    engine = AutonomousEngine()
    loop, queue = asyncio.get_running_loop(), asyncio.Queue()
    threading.Thread(target=lambda: [loop.call_soon_threadsafe(queue.put_nowait, line) for line in sys.stdin], daemon=True).start()
    answer = lambda value: print(json.dumps(value, default=str), flush=True)
    for _ in range(60):
        try:
            await startup()
            break
        except Exception:  # noqa: BLE001 - dependencies may still be restarting.
            await asyncio.sleep(0.5)
    from memory.worker_jobs import worker_jobs
    background = getattr(worker_jobs, 'reconcile_loop', None)  # As api.main does; absent in older code.
    reconciling = asyncio.create_task(background()) if background else None
    answer({'ready': True, 'reconciles': reconciling is not None})
    while True:
        command = json.loads(await queue.get())
        sid, owner = command['sid'], command['owner']
        try:
            if command['cmd'] == 'audit':
                answer(await audit_phase(sid))
                continue
            status, restored = None, None
            if command.get('restore'):
                restored = (await engine.restore(sid, owner)).get('status')
                if restored == 'already_running' and engine._runs.get(sid) and engine._runs[sid].active:
                    await drive(engine, sid, owner)  # An approval failed while storage was down; the owner clicks again.
                    status = engine.get_status(sid)
                elif restored == 'restored':
                    await drive(engine, sid, owner)
                    status = engine.get_status(sid)
            for _ in range(8):
                if status and status['reason_code'] != 'step_budget_exhausted':
                    break
                started = await engine.start(sid, owner, goal='web_mapping', target='127.0.0.1', max_steps=12)
                if started.get('status') != 'started':
                    status = engine.get_status(sid)
                    break
                await drive(engine, sid, owner)
                status = engine.get_status(sid)
            result = brief(status) if status and status.get('run_id') else {'run_state': 'not_started', 'reason_code': None}
            if result['run_state'] == 'completed':  # The API keeps a run in memory; only finished fixtures are dropped.
                engine._runs.pop(sid, None)
                engine._approvals.pop(sid, None)
            answer({'done': result, 'restored': restored, 'tasks': len(asyncio.all_tasks())})
        except Exception as exc:  # noqa: BLE001 - reported to the harness as a failed attempt.
            answer({'error': type(exc).__name__ + ': ' + str(getattr(exc, 'detail', exc))[:200]})


async def add_session() -> None:
    from memory.database_models import PentestSession, async_session, engine
    from memory.engagement_profiles import PrivateLabProfile, ProfileUpdate, profile_store
    plan = json.loads(os.environ['SOAK_SESSION'])
    async with async_session() as db:
        db.add(PentestSession(id=plan['sid'], user_id=plan['owner'], target='127.0.0.1', status='active',
                              scope={'targets': ['127.0.0.1'], 'ports': [plan['port']]}))
        await db.commit()
    await profile_store.update(plan['sid'], plan['owner'], ProfileUpdate(expected_revision=0, reason='Soak fixture', profile=PrivateLabProfile(
        targets=['127.0.0.1'], permitted_capabilities=['curl'], ports=[plan['port']], inventory=['127.0.0.1'], approval='sensitive',
        ownership_statement='The owner operates this loopback fixture and authorizes testing of it.',
        isolation={'network_isolated': True, 'description': 'Loopback fixture'}, intensity='aggressive', limits={'max_operations_per_hour': 600})))  # highest Lab rate ceiling
    await engine.dispose()


async def add_owner() -> None:
    from alembic import command as alembic
    from alembic.config import Config
    from memory.database_models import User, async_session, engine
    await asyncio.to_thread(alembic.upgrade, Config('alembic.ini'), 'head')
    async with async_session() as db:
        db.add(User(id=os.environ['SOAK_OWNER'], username='soak', password_hash='unused'))
        await db.commit()
    await engine.dispose()


# ── Parent ────────────────────────────────────────────────────────────────
def site(rng):
    """A random tree of pages with a few broken ones. Returns routes and the pages a map must reach."""
    width, routes, reachable = rng.randint(3, 8), {}, {'/'}
    top = [f'/a{n}x' for n in range(width)]
    routes['/'] = page(*top, '/logout', '/item/4/delete', 'http://127.0.0.1:9/out')
    for path in top:
        fault = rng.random()
        if fault < 0.06:
            routes[path] = (500, 'broken')
        elif fault < 0.10:
            routes[path] = (404, 'gone')
            continue
        else:
            children = [f'{path}/{name}' for name in rng.sample(['b', 'c', 'd', 'e'], rng.randint(0, 3))]
            routes[path] = page(*children)
            for child in children:
                routes[child] = page()
                reachable.add(child)
        reachable.add(path)
    return routes, reachable


class Stack:
    def __init__(self, seed):
        from cryptography.fernet import Fernet
        self.name, password = 'aria-soak-' + uuid.uuid4().hex[:8], secrets.token_hex(20)
        self.targets = [Target({}) for _ in range(POOL)]
        self.owner, self.rng, self.api, self.worker = str(uuid.uuid4()), random.Random(seed), None, None
        subprocess.run([PODMAN, 'run', '--detach', '--pull=never', '--name', self.name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}',
                        '-e', 'POSTGRES_PASSWORD', '-e', 'POSTGRES_DB=aria_soak_test', IMAGE], check=True, capture_output=True,
                       env={**os.environ, 'POSTGRES_PASSWORD': password})
        self.port = self.published()
        self.wait_database()
        for attempt in range(40):
            if subprocess.run([PODMAN, 'exec', self.name, 'createdb', '-U', ROLE, 'aria_worker_test'], capture_output=True).returncode == 0:
                break
            time.sleep(0.5)
        time.sleep(1)
        subprocess.run([PODMAN, 'exec', '-i', self.name, 'psql', '-q', '-U', ROLE, '-d', 'aria_worker_test'], check=True, capture_output=True,
                       text=True, input=Path('worker/schema.sql').read_text())
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            worker_port = probe.getsockname()[1]
        url = lambda db: f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{self.port}/{db}'
        self.env = {**os.environ, 'DATABASE_URL': url('aria_soak_test'), 'WORKER_DATABASE_URL': url('aria_worker_test'), 'REDIS_URL': 'redis://127.0.0.1:1/0',
                    'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(), 'KALI_AGENT_TOKEN': secrets.token_hex(32),
                    'KALI_AGENT_URL': f'http://127.0.0.1:{worker_port}', 'WORKER_PORT': str(worker_port), 'KALI_WORKER_PROTOCOL': 'jobs-v1',
                    'LLM_ROUTING': 'local', 'AUTO_RISK_THRESHOLD': 'green_only', 'AUTONOMOUS_STEP_DELAY_SECONDS': '0.05', 'BROWSER_DISCOVERY_ENABLED': 'false',
                    'SOAK_OWNER': self.owner, 'FIXTURE_OWNER': self.owner, 'FIXTURE_PORTS': json.dumps([target.port for target in self.targets])}
        self.run('--add-owner')

    def published(self):
        return subprocess.run([PODMAN, 'port', self.name, '5432/tcp'], check=True, capture_output=True, text=True).stdout.strip().split(':')[-1]

    def wait_database(self):
        for _ in range(80):
            if subprocess.run([PODMAN, 'exec', self.name, 'psql', '-U', ROLE, '-d', 'aria_soak_test', '-c', 'select 1'], capture_output=True).returncode == 0:
                return
            time.sleep(0.5)
        raise RuntimeError('database did not become ready')

    def run(self, *arguments, **extra):
        subprocess.run([sys.executable, '-m', 'integration.mapping_soak', *arguments], check=True, env={**self.env, **extra}, capture_output=True, timeout=90)

    def start_worker(self):
        self.worker = subprocess.Popen([sys.executable, '-m', 'integration.mapping_postgres', '--phase', 'worker'], env=self.env,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.worker.stdout.readline()
        time.sleep(0.4)

    def start_api(self):
        log = open(os.environ['SOAK_LOG'], 'ab') if os.environ.get('SOAK_LOG') else subprocess.DEVNULL
        self.api = subprocess.Popen([sys.executable, '-m', 'integration.mapping_soak', '--serve'], env=self.env, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=log, text=True)
        self.api.stdout.readline()

    def ask(self, command):
        self.api.stdin.write(json.dumps(command) + '\n')
        self.api.stdin.flush()
        line = self.api.stdout.readline()
        return json.loads(line) if line else None  # None: the process was killed

    def kill(self, name):
        process = getattr(self, name)
        if process and process.poll() is None:
            process.kill()
            process.wait()

    def sample(self):
        status = Path(f'/proc/{self.api.pid}/status').read_text()
        return {'rss_mb': round(int(status.split('VmRSS:')[1].split()[0]) / 1024, 1), 'open_files': len(list(Path(f'/proc/{self.api.pid}/fd').iterdir()))}

    def close(self):
        self.kill('api')
        self.kill('worker')
        subprocess.run([PODMAN, 'rm', '-f', '-t', '2', self.name], capture_output=True)


def main(minutes: float, seed: int, output: Path, kinds: list[str]) -> None:
    stack, cycles, started = Stack(seed), [], time.time()
    rng = stack.rng
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    record = lambda: output.write_text(json.dumps({'seed': seed, 'image': IMAGE, 'kinds': kinds, 'commit': commit, 'started': started,
                                                   'elapsed_s': round(time.time() - started), 'cycles': cycles}, indent=1) + '\n')
    try:
        stack.start_worker()
        stack.start_api()
        while time.time() - started < minutes * 60:
            number, target, sid = len(cycles), stack.targets[len(cycles) % POOL], str(uuid.uuid4())
            routes, reachable = site(rng)
            target.routes = routes
            target.log.clear()
            stack.run('--add-session', SOAK_SESSION=json.dumps({'sid': sid, 'owner': stack.owner, 'port': target.port}))
            chaos = rng.choice(kinds)
            cycle = {'number': number, 'chaos': chaos, 'pages': len(reachable), 'kills': 0, 'attempts': [], 'at': round(time.time() - started)}

            def disturb():
                for _ in range(2 if chaos == 'twice' else 1):
                    time.sleep(rng.uniform(0.3, 9.0))
                    if chaos in {'api', 'both', 'twice'}:
                        stack.kill('api')
                    if chaos in {'worker', 'both'}:
                        stack.kill('worker')
                    if chaos == 'database':
                        subprocess.run([PODMAN, 'restart', '-t', '1', stack.name], capture_output=True)
                    cycle['kills'] += 1
                    if chaos == 'twice':
                        time.sleep(4)
            agitator = threading.Thread(target=disturb, daemon=True) if chaos != 'none' else None
            if agitator:
                agitator.start()
            begin, restore, result, how = time.time(), False, None, None
            for attempt in range(20):
                if stack.worker.poll() is not None:
                    stack.start_worker()
                if chaos == 'database':
                    stack.wait_database()
                if stack.api.poll() is not None:
                    stack.start_api()
                    restore = True
                try:
                    answer = stack.ask({'cmd': 'cycle', 'sid': sid, 'owner': stack.owner, 'restore': restore})
                except (BrokenPipeError, OSError):
                    answer = None
                restore = True
                if answer is None:
                    cycle['attempts'].append('process ended')
                    stack.api.wait()
                    continue
                if 'error' in answer:
                    cycle['attempts'].append(answer['error'])
                    time.sleep(1.5)
                    continue
                result = answer['done']
                cycle['attempts'].append(f"{answer['restored'] or 'new'}:{result['run_state']}:{result['reason_code']}")
                if result['run_state'] == 'completed':
                    how = 'uninterrupted' if attempt == 0 else 'resumed' if answer['restored'] == 'restored' else 'restarted'
                    break
                time.sleep(1.5)
            if agitator:
                agitator.join()
            if stack.api.poll() is not None:  # killed after its answer
                stack.start_api()
            if stack.worker.poll() is not None:
                stack.start_worker()
            paths = target.paths()
            repeats = {path: paths.count(path) for path in set(paths) if paths.count(path) > 1}
            try:
                audit = stack.ask({'cmd': 'audit', 'sid': sid, 'owner': stack.owner}) or {}
            except (BrokenPipeError, OSError):
                audit = {}
            cycle.update(seconds=round(time.time() - begin, 1), completed=bool(result and result['run_state'] == 'completed'), recovered=how or 'stuck', requests=len(paths),
                         missing=sorted(reachable - set(paths)), repeated=repeats, extra_requests=sum(value - 1 for value in repeats.values()),
                         methods=sorted({method for method, _, _ in target.log}), forbidden=sorted(p for p in paths if 'logout' in p or 'delete' in p),
                         audit={key: audit.get(key) for key in ('jobs', 'every_job_has_one_consumed_authorization', 'every_consumed_command_was_human_approved')},
                         **stack.sample())
            cycles.append(cycle)
            record()
    finally:
        record()
        stack.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--minutes', type=float, default=100)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--output', type=Path, default=OUT / 'soak.json')
    parser.add_argument('--kinds', nargs='+', default=['none', 'api', 'api', 'worker', 'both', 'twice', 'database'],
                        choices=['none', 'api', 'worker', 'both', 'twice', 'database'])
    for flag in ('--serve', '--add-session', '--add-owner'):
        parser.add_argument(flag, action='store_true')
    chosen = parser.parse_args()
    if chosen.serve:
        asyncio.run(serve())
    elif chosen.add_session:
        asyncio.run(add_session())
    elif chosen.add_owner:
        asyncio.run(add_owner())
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        main(chosen.minutes, chosen.seed, chosen.output, chosen.kinds)
