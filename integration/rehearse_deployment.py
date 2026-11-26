"""Rehearse deployment, acceptance, rollback and roll-forward of a candidate commit. Nothing is deployed.

A throw-away checkout plays the service's working directory and is switched between the deployed
and the candidate commit exactly as the procedure does (stop, switch, verify, start). The real API
of each commit serves one disposable PostgreSQL through its real HTTP interface; the worker runs the
DEPLOYED commit's code, because it is deployed separately. The owner's service, database, worker and
credentials are not touched, and no model or provider is contacted.

    python -m integration.rehearse_deployment --deployed a7203e8 --candidate HEAD
"""
import argparse
import asyncio
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

PODMAN, IMAGE, ROLE, DB = '/usr/bin/podman', 'docker.io/library/postgres:16.6', 'aria_fixture', 'aria_deploy_test'
HERE = Path(__file__).resolve()
FINGERPRINTED = ('api', 'agents', 'memory', 'orchestrator', 'config', 'security', 'llm', 'migrations')
# Reads an owner's browser makes. Every one must answer, before and after each switch.
READS = ['/api/session/{sid}', '/api/session/{sid}/restore', '/api/engagements/{sid}/profile', '/api/pentest/{sid}/autonomous/status',
         '/api/pentest/{sid}/autonomous/approvals', '/api/pentest/{sid}/decision-log', '/api/pentest/{sid}/kb-snapshot', '/api/team/{sid}', '/api/team/{sid}/events',
         '/api/team/{sid}/research', '/api/team/{sid}/findings', '/api/team/{sid}/model-budget', '/api/mission/{sid}/accounting', '/api/mission/{sid}/campaigns',
         '/api/mission/{sid}/events', '/api/mission/{sid}/operations', '/api/mission/{sid}/topology', '/api/history/{sid}', '/api/running/{sid}',
         '/api/application-map/{sid}', '/api/report/{sid}/drafts', '/api/pentest/{sid}/campaign', '/api/pentest/{sid}/campaign/events', '/api/pentest/{sid}/campaign/health']
PAGES = ['/', '/login', '/dashboard', '/static/scripts/app.js']
# Values that legitimately differ between two reads of unchanged data.
# Value changes the candidate makes on purpose, matched exactly and listed in docs/deployment-procedure.md.
# They are reported as declared changes; any other change to existing data still fails the check.
DECLARED_CHANGES = {
    '/accounting': r'\.usage\.(calls|reserved_tokens|reported_tokens|reserved_cost_microusd|reported_cost_microusd|'
                   r'unknown_usage_calls|unknown_cost_calls): null -> 0',     # no usage ledger yet means zero usage
}


def split_declared(changed: dict) -> tuple[dict, dict]:
    import re
    declared, unexpected = {}, {}
    for path, items in changed.items():
        pattern = next((rule for suffix, rule in DECLARED_CHANGES.items() if path.endswith(suffix)), None)
        for item in items:
            target = declared if pattern and re.fullmatch(pattern, item) else unexpected
            target.setdefault(path, []).append(item)
    return declared, unexpected


VOLATILE = {'timings', 'elapsed_seconds', 'server_time', 'generated_at', 'now', 'observed_at', 'as_of', 'retrieved_at', 'checked_at', 'next_window_at', 'age_seconds',
            'next_window_open', 'last_heartbeat_at'}


def fingerprint(tree: Path) -> str:
    digest = hashlib.sha256()
    for directory in FINGERPRINTED:
        for source in sorted((tree / directory).rglob('*.py')):
            digest.update(str(source.relative_to(tree)).encode())
            digest.update(source.read_bytes())
    return digest.hexdigest()[:16]


def stable(value):
    if isinstance(value, dict):
        return {key: stable(item) for key, item in value.items() if key not in VOLATILE}
    if isinstance(value, list):
        items = [stable(item) for item in value]  # The job list has no defined order.
        return sorted(items, key=lambda item: str(item['job_id'])) if items and all(isinstance(item, dict) and 'job_id' in item for item in items) else items
    return value


def differences(before, after, path='') -> tuple[list[str], list[str]]:
    """(changed or lost values, newly added fields) between two reads of the same resource."""
    if isinstance(before, dict) and isinstance(after, dict):
        changed, added = [], [f'{path}.{key}' for key in after if key not in before]
        for key, value in before.items():
            if key not in after:
                changed.append(f'{path}.{key} disappeared')
            else:
                deeper = differences(value, after[key], f'{path}.{key}')
                changed, added = changed + deeper[0], added + deeper[1]
        return changed, added
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        changed, added = [], []
        for number, (left, right) in enumerate(zip(before, after)):
            deeper = differences(left, right, f'{path}[{number}]')
            changed, added = changed + deeper[0], added + deeper[1]
        return changed, added
    return ([] if before == after else [f'{path}: {json.dumps(before)[:60]} -> {json.dumps(after)[:60]}']), []


def compare(before: dict, after: dict, ignore: set, names: dict) -> tuple[dict, set]:
    """Resources whose answer changed, and every changed field. `ignore` holds fields that a plain restart changes."""
    changed, fields = {}, set()
    for path, (status, content) in before.items():
        lost, _ = differences(stable(content), stable(after[path][1]))
        for sid, name in names.items():
            path, lost = path.replace(sid, name), [item.replace(sid, name) for item in lost]
        kept = [item for item in lost if (path, item.split(':')[0]) not in ignore]
        fields |= {(path, item.split(':')[0]) for item in lost}
        if kept or status != after_status(after, before, path, names):
            changed[path] = kept[:5] or ['status changed']
    return changed, fields


def after_status(after: dict, before: dict, path: str, names: dict):
    for sid, name in names.items():
        path = path.replace(name, sid)
    return after[path][0]


async def create_owner() -> None:
    from alembic import command as alembic
    from alembic.config import Config
    from memory.database_models import User, UserRole, async_session
    from security.credentials import hash_password
    await asyncio.to_thread(alembic.upgrade, Config('alembic.ini'), 'head')
    async with async_session() as db:
        db.add(User(id=str(uuid.uuid4()), username='labadmin', password_hash=hash_password(os.environ['REHEARSAL_PASSWORD']), role=UserRole.ADMIN))
        await db.commit()


class Service:
    """The checkout, its process and the owner's HTTP session."""

    def __init__(self, tree, env, port, password):
        self.tree, self.env, self.port, self.password, self.token, self.process = tree, env, port, password, '', None

    def switch(self, commit):
        subprocess.run(['git', 'switch', '-q', '--detach', commit], cwd=self.tree, check=True, capture_output=True)
        return fingerprint(self.tree)

    def start(self):
        self.process = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'api.main:app', '--host', '127.0.0.1', '--port', str(self.port), '--workers', '1',
                                         '--timeout-graceful-shutdown', '10', '--log-level', 'error'], cwd=self.tree, env=self.env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        begin = time.time()
        while time.time() - begin < 60:
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{self.port}/api/health', timeout=2) as answer:
                    return {'build': answer.headers.get('x-aria-build'), 'ready_after_s': round(time.time() - begin, 1)}
            except OSError:
                if self.process.poll() is not None:
                    return {'build': None, 'exit': self.process.returncode}
                time.sleep(0.25)
        return {'build': None, 'timeout': True}

    def stop(self):
        begin = time.time()
        self.process.send_signal(signal.SIGTERM)
        try:
            self.process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        return {'stopped_after_s': round(time.time() - begin, 1), 'exit': self.process.returncode}

    def call(self, method, path, body=None):
        request = urllib.request.Request(f'http://127.0.0.1:{self.port}{path}', method=method, data=None if body is None else json.dumps(body).encode(),
                                         headers={'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + self.token} if self.token else {})})
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                raw = answer.read()
                status, kind = answer.status, answer.headers.get('content-type', '')
        except urllib.error.HTTPError as error:
            raw, status, kind = error.read(), error.code, error.headers.get('content-type', '')
        return status, json.loads(raw) if 'json' in kind and raw else raw.decode('utf-8', 'replace')[:200]

    def login(self):
        status, answer = self.call('POST', '/api/login', {'username': 'labadmin', 'password': self.password})
        self.token = answer['token']
        return status

    def reads(self, sessions):
        return {path.format(sid=sid): self.call('GET', path.format(sid=sid)) for sid in sessions for path in READS} | {path: (self.call('GET', path)[0], None) for path in PAGES}

    def session(self, port, capabilities=('curl',)):
        status, answer = self.call('POST', '/api/session/new', {'target': '127.0.0.1', 'name': 'rehearsal', 'scope': {'targets': ['127.0.0.1'], 'ports': [port], 'exclusions': []}})
        sid = answer.get('session_id') or answer['id']
        update = {'expected_revision': 0, 'reason': 'Rehearsal fixture', 'profile': {
            'kind': 'private_lab', 'targets': ['127.0.0.1'], 'permitted_capabilities': list(capabilities), 'ports': [port], 'inventory': ['127.0.0.1'], 'approval': 'sensitive',
            'ownership_statement': 'The owner operates this loopback fixture and authorizes testing of it.',
            'isolation': {'network_isolated': True, 'description': 'Loopback fixture'}, 'limits': {'max_operations_per_hour': 120}}}  # the standard intensity ceiling
        profile = self.call('PUT', f'/api/engagements/{sid}/profile', update)
        assert (status, profile[0]) == (200, 200), (status, answer, profile)
        return sid

    def map(self, sid, runs=4):
        """Map through the HTTP interface, approving each exact command and starting the next run, as the owner would."""
        total = {}
        for number in range(runs):
            run = self.one_run(sid, 12)
            total = {**run, 'approved': total.get('approved', 0) + run.get('approved', 0), 'runs': number + 1}
            if run.get('reason') != 'step_budget_exhausted':
                break
        return total

    def pause(self, sid):
        self.call('POST', f'/api/pentest/{sid}/campaign/pause', {})
        for _ in range(60):
            state = self.call('GET', f'/api/pentest/{sid}/campaign')[1].get('state')
            if state == 'paused':
                break
            time.sleep(0.5)
        return state

    def one_run(self, sid, steps):
        status, answer = self.call('POST', f'/api/pentest/{sid}/autonomous/start', {'goal': 'web_mapping', 'target': '127.0.0.1', 'max_steps': steps})
        if answer.get('status') != 'started':
            return {'http': status, 'started': answer.get('status') or answer.get('run_state'), 'reason': answer.get('reason_code')}
        approved, deadline = 0, time.time() + 120
        while time.time() < deadline:
            run = self.call('GET', f'/api/pentest/{sid}/autonomous/status')[1]
            if not run.get('active'):
                break
            pending = self.call('GET', f'/api/pentest/{sid}/autonomous/approvals')[1]
            for item in pending if isinstance(pending, list) else pending.get('approvals') or pending.get('pending') or []:
                approved += self.call('POST', f'/api/pentest/{sid}/autonomous/approve', {'action_id': item['action_id'], 'decision': 'approve'})[0] == 200
            time.sleep(0.1)
        return {'http': status, 'state': run.get('run_state'), 'reason': run.get('reason_code'), 'approved': approved, 'model_calls': run.get('model_calls'),
                'candidates': [[item['category'], item['confirmation']] for item in run.get('candidates', [])]}


def campaign(goal, **extra):
    return {'goal': goal, 'target': '127.0.0.1', 'timezone': 'UTC', 'weekdays': [0, 1, 2, 3, 4], 'window_start': '00:00', 'window_end': '23:59', 'max_steps': 6, **extra}


def main(deployed: str, candidate: str) -> int:
    from cryptography.fernet import Fernet
    sys.path.insert(0, str(HERE.parents[1]))
    from integration.mapping_postgres import Target, issues
    repo = subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], check=True, capture_output=True, text=True).stdout.strip()
    commit = lambda name: subprocess.run(['git', 'rev-parse', name + '^{commit}'], check=True, capture_output=True, text=True).stdout.strip()
    deployed, candidate = commit(deployed), commit(candidate)
    name, password, login = 'aria-deploy-' + uuid.uuid4().hex[:8], secrets.token_hex(20), secrets.token_urlsafe(24)
    result: dict = {'deployed': deployed, 'candidate': candidate, 'image': IMAGE, 'phases': {}}
    phases, target, worker, service = result['phases'], Target(issues()), None, None
    with tempfile.TemporaryDirectory() as folder:
        checkout, worker_tree = Path(folder) / 'service', Path(folder) / 'worker'
        for tree, at in ((checkout, deployed), (worker_tree, deployed)):
            subprocess.run(['git', '--git-dir', repo, 'worktree', 'add', '-q', '--detach', str(tree), at], check=True)
        shutil.copy(HERE.with_name('mapping_postgres.py'), worker_tree / 'integration' / 'mapping_postgres.py')
        subprocess.run([PODMAN, 'run', '--detach', '--pull=never', '--name', name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}', '-e', 'POSTGRES_PASSWORD',
                        '-e', f'POSTGRES_DB={DB}', IMAGE], check=True, capture_output=True, env={**os.environ, 'POSTGRES_PASSWORD': password})
        try:
            db_port = subprocess.run([PODMAN, 'port', name, '5432/tcp'], check=True, capture_output=True, text=True).stdout.strip().split(':')[-1]
            for _ in range(80):
                time.sleep(0.5)
                if subprocess.run([PODMAN, 'exec', name, 'psql', '-U', ROLE, '-d', DB, '-c', 'select 1'], capture_output=True).returncode == 0:
                    break
            time.sleep(2)
            subprocess.run([PODMAN, 'exec', name, 'createdb', '-U', ROLE, 'aria_worker_test'], check=True, capture_output=True)
            subprocess.run([PODMAN, 'exec', '-i', name, 'psql', '-q', '-U', ROLE, '-d', 'aria_worker_test'], check=True, capture_output=True, text=True,
                           input=(worker_tree / 'worker/schema.sql').read_text())
            ports = []
            for _ in range(2):
                with socket.socket() as probe:
                    probe.bind(('127.0.0.1', 0))
                    ports.append(probe.getsockname()[1])
            url = lambda database: f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{db_port}/{database}'
            env = {'PATH': os.environ['PATH'], 'HOME': folder, 'LANG': 'C.UTF-8', 'DATABASE_URL': url(DB), 'WORKER_DATABASE_URL': url('aria_worker_test'),
                   'REDIS_URL': 'redis://127.0.0.1:1/0', 'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(), 'KALI_AGENT_TOKEN': secrets.token_hex(32),
                   'KALI_AGENT_URL': f'http://127.0.0.1:{ports[1]}', 'WORKER_PORT': str(ports[1]), 'KALI_WORKER_PROTOCOL': 'jobs-v1', 'LLM_ROUTING': 'local',
                   'AUTO_RISK_THRESHOLD': 'green_only', 'AUTONOMOUS_STEP_DELAY_SECONDS': '0.05', 'REPORT_OUTPUT_DIR': folder, 'REHEARSAL_PASSWORD': login,
                   'FIXTURE_PORTS': json.dumps([target.port])}
            subprocess.run([sys.executable, str(HERE), '--create-owner'], check=True, cwd=checkout, env={**env, 'PYTHONPATH': str(checkout)}, capture_output=True)
            worker = subprocess.Popen([sys.executable, '-m', 'integration.mapping_postgres', '--phase', 'worker'], cwd=worker_tree, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True)
            worker.stdout.readline()
            service = Service(checkout, env, ports[0], login)

            # 1. The deployed build and the data it writes.
            expected = service.switch(deployed)
            started = service.start()
            login_status = service.login()
            old, scheduled = service.session(target.port, ('curl', 'searchsploit')), service.session(target.port, ('curl', 'searchsploit'))
            wrote = {'http_check': service.call('POST', f'/api/pentest/{old}/autonomous/start', {'goal': 'http_check', 'target': '127.0.0.1', 'max_steps': 3})[0],
                     'task': service.call('POST', f'/api/team/{old}/tasks', {'request_id': str(uuid.uuid4()), 'task': {'owner_role': 'recon', 'objective': 'Rehearsal task',
                         'expected_output': 'None', 'completion_criteria': ['None']}})[0],
                     'mapping_before': service.call('POST', f'/api/pentest/{old}/autonomous/start', {'goal': 'web_mapping', 'target': '127.0.0.1'})[1].get('reason_code'),
                     'campaign': service.call('POST', f'/api/pentest/{scheduled}/campaign/start', campaign('http_check'))[0]}
            wrote['campaign_paused'] = service.pause(scheduled)
            names = {old: 'OLD', scheduled: 'SCHEDULED'}
            first = service.reads([old, scheduled])
            service.stop()
            service.start()  # Control: the same build restarts. Whatever this changes is not the deployment's doing.
            before = service.reads([old, scheduled])
            unexplained, restart_effects = compare(first, before, set(), names)
            service.stop()
            service.start()
            stable_reads = service.reads([old, scheduled])
            restart_effects |= compare(before, stable_reads, set(), names)[1]
            before = stable_reads
            phases['deployed'] = {'fingerprint': expected, **started, 'login': login_status, 'wrote': wrote, 'reads': sorted({status for status, _ in before.values()}),
                                  'restart_alone_changes': sorted(' '.join(item) for item in restart_effects), **service.stop()}

            # 2. Deploy: the process is down while the files change.
            expected = service.switch(candidate)
            started = service.start()
            after = service.reads([old, scheduled])
            changed, _ = compare(before, after, restart_effects, names)
            declared, changed = split_declared(changed)
            added = {path.split('/')[-1] + item.split('[')[0] for path, (_, content) in before.items() for item in differences(stable(content), stable(after[path][1]))[1]}
            mapped, chained = service.session(target.port), service.session(target.port)
            run = service.map(mapped)
            accepted = {'mapping': run, 'research_candidates': len((service.call('GET', f'/api/team/{mapped}/research')[1] or {}).get('hypotheses', [])),
                        'campaign': service.call('POST', f'/api/pentest/{chained}/campaign/start', campaign('web_mapping', max_runs=3))[0]}
            time.sleep(6)  # the supervisor may already start the campaign's first run; leave it waiting for approval
            campaign_state = service.call('GET', f'/api/pentest/{chained}/campaign')[1]
            service.pause(chained)
            first = service.reads([mapped])
            service.stop()
            service.start()  # Control restart of the candidate.
            new_reads = service.reads([mapped, chained])
            candidate_effects = compare(first, new_reads, set(), {mapped: 'MAPPED'})[1]
            phases['candidate'] = {'fingerprint': expected, **started, 'token_still_valid': after[READS[0].format(sid=old)][0] == 200, 'changed_existing_data': changed,
                                   'declared_changes': declared,
                                   'added_fields': sorted(added)[:40], 'accepted': accepted, 'campaign': {key: campaign_state.get(key) for key in ('state', 'goal', 'reason_code')},
                                   'reads': sorted({status for status, _ in new_reads.values()}),
                                   'restart_alone_changes': sorted(' '.join(item) for item in candidate_effects), **service.stop()}

            # 3. Roll back, with the candidate's data still in the database.
            expected = service.switch(deployed)
            started = service.start()
            time.sleep(4)  # the deployed supervisor meets the candidate's campaign
            old_again, foreign = service.reads([old, scheduled]), service.reads([mapped, chained])
            broken = {path.replace(mapped, 'MAPPED').replace(chained, 'CHAINED'): status for path, (status, _) in foreign.items()
                      if status != new_reads[path][0] and status >= 400}
            regressed, _ = compare(before, old_again, restart_effects, names)
            left = service.call('GET', f'/api/pentest/{chained}/campaign')[1]
            fresh = service.session(target.port, ('curl', 'searchsploit'))
            phases['rollback'] = {'fingerprint': expected, **started, 'existing_data_differs': regressed, 'unreadable_candidate_data': broken,
                                  'server_errors': sum(status >= 500 for status, _ in (*old_again.values(), *foreign.values())),
                                  'candidate_campaign': {key: left.get(key) for key in ('state', 'goal', 'reason_code')} if isinstance(left, dict) else left,
                                  'new_work_on_old_build': service.call('POST', f'/api/pentest/{fresh}/autonomous/start', {'goal': 'http_check', 'target': '127.0.0.1'})[0],
                                  **service.stop()}

            # 4. Roll forward again: nothing the candidate wrote was lost.
            expected = service.switch(candidate)
            started = service.start()
            again = service.reads([mapped])
            missing, _ = compare({path: value for path, value in new_reads.items() if path in again}, again, candidate_effects, {mapped: 'MAPPED'})
            phases['roll_forward'] = {'fingerprint': expected, **started, 'mapping_data_differs': missing, 'second_mapping': service.map(service.session(target.port)), **service.stop()}
        finally:
            for process in (service.process if service else None, worker):
                if process and process.poll() is None:
                    process.kill()
                    process.wait()
            subprocess.run([PODMAN, 'rm', '-f', '-t', '2', name], capture_output=True)
            for tree in (checkout, worker_tree):
                subprocess.run(['git', '--git-dir', repo, 'worktree', 'remove', '--force', str(tree)], capture_output=True)
    result['target_requests'] = {'methods': sorted({method for method, _, _ in target.log}), 'state_changing': sorted({path for path in target.paths() if 'cancel' in path})}
    phase = phases
    result['checks'] = {
        'each_start_reports_the_expected_build': all(item['build'] == item['fingerprint'] for item in phase.values()),
        'clean_stops': all(item['exit'] in {0, -15} for item in phase.values()),
        'existing_data_unchanged_after_deploy': not phase['candidate']['changed_existing_data'],
        'sign_in_survives_deploy': phase['candidate']['token_still_valid'],
        'candidate_maps_end_to_end': phase['candidate']['accepted']['mapping'].get('state') == 'completed' and phase['candidate']['accepted']['research_candidates'] > 0,
        'candidate_made_no_model_call': phase['candidate']['accepted']['mapping'].get('model_calls') == 0,
        'candidate_works_with_the_deployed_worker': phase['candidate']['accepted']['mapping'].get('approved', 0) > 0,
        'existing_data_unchanged_after_rollback': not phase['rollback']['existing_data_differs'],
        'no_server_error_after_rollback': phase['rollback']['server_errors'] == 0,
        'candidate_data_readable_after_rollback': not phase['rollback']['unreadable_candidate_data'],
        'old_build_accepts_new_work_after_rollback': phase['rollback']['new_work_on_old_build'] == 200,
        'nothing_lost_after_roll_forward': not phase['roll_forward']['mapping_data_differs'],
        'mapping_works_after_roll_forward': phase['roll_forward']['second_mapping'].get('state') == 'completed',
        'target_saw_only_safe_requests': result['target_requests'] == {'methods': ['GET'], 'state_changing': []}}
    output = Path('.local-lab/deployment-rehearsal.json')
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(result, indent=1) + '\n')
    print(json.dumps(result['checks'], indent=1))
    return not all(result['checks'].values())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deployed', default='a7203e8')
    parser.add_argument('--candidate', default='HEAD')
    parser.add_argument('--create-owner', action='store_true')
    parsed = parser.parse_args()
    if parsed.create_owner:
        asyncio.run(create_owner())
    else:
        sys.exit(main(parsed.deployed, parsed.candidate))
