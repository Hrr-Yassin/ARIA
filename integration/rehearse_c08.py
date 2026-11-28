"""Rehearse the prepared C08 settlement against the deployed code and a disposable ledger.

The API is the real one, started from a worktree of the deployed commit, with no .env, an
unreachable worker and Redis, and a fresh PostgreSQL seeded with exactly the live numbers.
No provider is contacted and the owner's service and database are not touched.

    python -m integration.rehearse_c08 --deployed a7203e8
"""
import argparse
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

PODMAN, IMAGE, ROLE, DB = '/usr/bin/podman', 'docker.io/library/postgres:16.6', 'aria_fixture', 'aria_c08_test'
TOOL = Path(__file__).with_name('openrouter_recovery.py')


async def seed() -> None:
    from alembic import command as alembic
    from alembic.config import Config
    from llm.engagement_budget import ModelLimits, engagement_context, model_accounting
    from memory.database_models import DecisionLog, PentestSession, User, UserAPIKey, UserRole, async_session
    from llm.pool_manager import pool_manager
    from security.credentials import hash_password
    from sqlalchemy.orm.attributes import flag_modified
    plan = json.loads(os.environ['C08_PLAN'])
    await asyncio.to_thread(alembic.upgrade, Config('alembic.ini'), 'head')
    owner, sid = str(uuid.uuid4()), plan['sid']
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    quote = {'id': str(uuid.uuid4()), 'provider': 'openrouter', 'model': plan['model'], 'endpoint': plan['route'], 'input_usd_per_million': '0.01456',
             'output_usd_per_million': '0.02912', 'microusd_per_million': 29120, 'retrieved_at': now.isoformat(),
             'expires_at': (now + timedelta(hours=23)).isoformat(), 'source': 'fixture', 'authenticated': True, 'structured_outputs': True}
    async with async_session() as db:
        db.add(User(id=owner, username='labadmin', password_hash=hash_password(os.environ['C08_PASSWORD']), role=UserRole.ADMIN))
        await db.flush()
        db.add(PentestSession(id=sid, user_id=owner, target='fixture.invalid', scope={}, metadata_={'model_tariffs': {plan['model']: quote}}))
        db.add(UserAPIKey(id=str(uuid.uuid4()), user_id=owner, provider='openrouter', is_active=True, encrypted_key=pool_manager.encrypt_key('fixture-key')))
        await db.commit()
    await model_accounting.configure(sid, owner, ModelLimits(max_calls=30, max_tokens=400_000, max_cost_microusd=50_000, tariffs=[
        {'provider': 'openrouter', 'model': plan['model'], 'microusd_per_million': 29120, 'quote_id': quote['id']}]))
    ids = []
    for size in (30_000, 2_000, 2_603):  # two attempts settled earlier by the owner, then C08
        binding = engagement_context.set({'session_id': sid, 'owner': owner})
        try:
            attempt = await model_accounting.reserve(owner, 'openrouter', plan['model'], 'x' * size, '')
        finally:
            engagement_context.reset(binding)
        ids.append(attempt['id'])
        await model_accounting.settle(attempt, {'success': False, 'error': 'rate_limited', 'provider_error': {'http_status': 429, 'code': 429}})
        if len(ids) < 3:
            await model_accounting.reconcile_unknown(sid, owner, attempt['id'], 'Fixture: earlier owner estimate')
    async with async_session() as db:  # give C08 its real identity and the ledger its real totals
        row = await db.get(DecisionLog, ids[-1])
        data = {**row.metadata_, 'id': plan['attempt_id'], 'reserved_tokens': plan['reserved_tokens'], 'reserved_cost_microusd': plan['reserved_cost_microusd']}
        await db.delete(row)
        await db.flush()
        db.add(DecisionLog(id=plan['attempt_id'], session_id=sid, user_id=owner, decision_type='model_attempt', metadata_=data))
        session = await db.get(PentestSession, sid)
        metadata = dict(session.metadata_)
        metadata['model_usage'] = {**metadata['model_usage'], **plan['expected'], 'stopped': True, 'stop_reason': 'unknown_usage'}
        session.metadata_ = metadata
        flag_modified(session, 'metadata_')
        await db.commit()


def main(deployed: str) -> int:
    from cryptography.fernet import Fernet
    sys.path.insert(0, str(TOOL.parent.parent))
    from integration.openrouter_recovery import C08, EXPECTED, MODEL, ROUTE, SID, STATEMENT
    repo = subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], check=True, capture_output=True, text=True).stdout.strip()
    name, password, login_password = 'aria-c08-' + uuid.uuid4().hex[:8], secrets.token_hex(20), secrets.token_urlsafe(24)
    result: dict = {'deployed_commit': deployed, 'image': IMAGE, 'steps': []}
    with tempfile.TemporaryDirectory() as folder:
        tree = Path(folder) / 'deployed'
        subprocess.run(['git', '--git-dir', repo, 'worktree', 'add', '-q', '--detach', str(tree), deployed], check=True)
        login = Path(folder) / 'login.txt'
        login.write_text(f'Username: labadmin\nPassword: {login_password}\n')
        subprocess.run([PODMAN, 'run', '--detach', '--rm', '--pull=never', '--name', name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}',
                        '-e', 'POSTGRES_PASSWORD', '-e', f'POSTGRES_DB={DB}', IMAGE], check=True, capture_output=True, env={**os.environ, 'POSTGRES_PASSWORD': password})
        api = None
        try:
            port = subprocess.run([PODMAN, 'port', name, '5432/tcp'], check=True, capture_output=True, text=True).stdout.strip().split(':')[-1]
            for _ in range(60):
                time.sleep(0.5)
                if subprocess.run([PODMAN, 'exec', name, 'psql', '-U', ROLE, '-d', DB, '-c', 'select 1'], capture_output=True).returncode == 0:
                    break
            time.sleep(2)
            with socket.socket() as probe:
                probe.bind(('127.0.0.1', 0))
                http = probe.getsockname()[1]
            env = {'PATH': os.environ['PATH'], 'HOME': folder, 'LANG': 'C.UTF-8', 'DATABASE_URL': f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{port}/{DB}',
                   'REDIS_URL': 'redis://127.0.0.1:1/0', 'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(),
                   'KALI_AGENT_TOKEN': secrets.token_hex(32), 'KALI_AGENT_URL': '', 'LLM_ROUTING': 'local', 'CAMPAIGN_SUPERVISOR_ENABLED': 'false',
                   'REPORT_OUTPUT_DIR': folder, 'C08_PASSWORD': login_password, 'OPENROUTER_MODEL': MODEL, 'C08_PLAN': json.dumps(
                       {**C08, 'sid': SID, 'model': MODEL, 'route': ROUTE, 'expected': EXPECTED})}
            subprocess.run([sys.executable, str(Path(__file__).resolve()), '--seed'], check=True, cwd=tree, env={**env, 'PYTHONPATH': str(tree)})
            api = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'api.main:app', '--host', '127.0.0.1', '--port', str(http), '--log-level', 'error'],
                                   cwd=tree, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(120):
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{http}/api/health', timeout=2) as answer:
                        result['api_build'] = answer.headers.get('x-aria-build')
                        break
                except OSError:
                    time.sleep(0.5)

            def run(label, *arguments):
                done = subprocess.run([sys.executable, str(TOOL), *arguments], cwd=tree, capture_output=True, text=True, timeout=60,
                                      env={**env, 'PYTHONPATH': str(tree), 'ARIA_RECOVERY_BASE': f'http://127.0.0.1:{http}', 'ARIA_RECOVERY_LOGIN': str(login)})
                text = done.stdout[done.stdout.index('{'):] if '{' in done.stdout else '{}'
                result['steps'].append({'step': label, 'exit': done.returncode, 'output': json.loads(text)})
                return result['steps'][-1]['output']
            run('status before', 'status')
            run('prepared only', 'settle')
            run('wrong statement', 'settle', '--owner-approval', STATEMENT.replace('10,797', '10,798'))
            run('exact statement', 'settle', '--owner-approval', STATEMENT)
            run('second submission', 'settle', '--owner-approval', STATEMENT)
        finally:
            if api:
                api.terminate()
                api.wait(timeout=20)
            subprocess.run([PODMAN, 'stop', '-t', '2', name], capture_output=True)
            subprocess.run(['git', '--git-dir', repo, 'worktree', 'remove', '--force', str(tree)], capture_output=True)
    output = Path('.local-lab/c08-rehearsal.json')
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(result, indent=1) + '\n')
    steps = {item['step']: item for item in result['steps']}
    # The settlement returns the state after it; one more sign-in would meet the login rate limit.
    before, after = steps['status before']['output'], steps['exact statement']['output']['after']
    result['checks'] = {
        'live_numbers_reproduced': before['usage'] == {**EXPECTED, 'stopped': True, 'stop_reason': 'unknown_usage'},
        'blocked_before': before['admission']['reasons'] == ['unknown_usage'],
        'preparing_changes_nothing': steps['prepared only']['output'].get('executed') is False and not steps['prepared only']['output']['preconditions_unmet'],
        'wrong_statement_refused': steps['wrong statement']['output'].get('refused', '').startswith('the owner approval does not match'),
        'settled_once': steps['exact statement']['output'].get('http_status') == 200,
        'second_submission_refused': steps['second submission']['output'].get('refused', '').startswith('the live ledger differs'),
        'stop_cleared': after['usage']['stopped'] is False and after['admission']['reasons'] == [],
        'accounted_totals': (after['usage']['reported_tokens'], after['usage']['reported_cost_microusd']) == (51_641, 1_505),
        'reservations_unchanged': all(after['usage'][key] == EXPECTED[key] for key in ('calls', 'reserved_tokens', 'reserved_cost_microusd')),
        'actual_usage_still_unknown': after['c08']['reported_tokens'] is None and after['c08']['reported_cost_microusd'] is None,
        'recorded_as_estimate': (after['c08']['reconciliation'] or {}).get('estimated_tokens') == 10_797,
        'approval_untouched': before['approved_tariffs'] == after['approved_tariffs'] and before['approved_at'] == after['approved_at']}
    output.write_text(json.dumps(result, indent=1) + '\n')
    print(json.dumps({'api_build': result.get('api_build'), **result['checks']}, indent=1))
    return not all(result['checks'].values())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deployed', default='a7203e8')
    parser.add_argument('--seed', action='store_true')
    parsed = parser.parse_args()
    if parsed.seed:
        asyncio.run(seed())
    else:
        sys.exit(main(parsed.deployed))
