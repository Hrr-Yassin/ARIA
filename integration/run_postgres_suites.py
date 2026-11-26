"""Run the SQL integration suites on one fresh rootless PostgreSQL container, then remove it.

    python -m integration.run_postgres_suites [suite ...]
"""
import os
import secrets
import subprocess
import sys
import time
import uuid

SUITES = ['test_campaign_postgres', 'test_campaign_execution_postgres', 'test_checkpoint_postgres', 'test_knowledge_store_postgres',
          'test_mission_state_postgres', 'test_observability_postgres', 'test_review_recovery_postgres', 'test_specialist_postgres',
          'test_evidence_reevaluation_postgres', 'test_accounting_reconciliation_postgres']
PODMAN, IMAGE, ROLE, DB = '/usr/bin/podman', 'docker.io/library/postgres:16.6', 'aria_fixture', 'aria_suites_test'


def main() -> int:
    from cryptography.fernet import Fernet
    name, password, failed = 'aria-suites-' + uuid.uuid4().hex[:10], secrets.token_hex(20), []
    subprocess.run([PODMAN, 'run', '--detach', '--rm', '--pull=never', '--name', name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}',
                    '-e', 'POSTGRES_PASSWORD', '-e', f'POSTGRES_DB={DB}', IMAGE], check=True, capture_output=True, env={**os.environ, 'POSTGRES_PASSWORD': password})
    try:
        port = subprocess.run([PODMAN, 'port', name, '5432/tcp'], check=True, capture_output=True, text=True).stdout.strip().splitlines()[0].split(':')[-1]
        for _ in range(60):
            time.sleep(0.5)
            if subprocess.run([PODMAN, 'exec', name, 'psql', '-U', ROLE, '-d', DB, '-c', 'select 1'], capture_output=True).returncode == 0:
                break
        time.sleep(2)
        env = {**os.environ, 'ARIA_INTEGRATION': '1', 'DATABASE_URL': f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{port}/{DB}',
               'REDIS_URL': 'redis://127.0.0.1:1/15', 'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(),
               'KALI_AGENT_TOKEN': secrets.token_hex(32), 'KALI_AGENT_URL': '', 'LLM_ROUTING': 'local'}
        for suite in sys.argv[1:] or SUITES:
            run = subprocess.run([sys.executable, '-m', 'unittest', 'integration.' + suite], env=env, capture_output=True, text=True, timeout=600)
            tail = [line for line in run.stderr.splitlines() if line.startswith(('Ran ', 'OK', 'FAILED', 'FAIL:', 'ERROR:')) or 'Error:' in line]
            print(suite, '|', ' '.join(tail[-4:])[:300], flush=True)
            if run.returncode:
                failed.append(suite)
    finally:
        subprocess.run([PODMAN, 'stop', '-t', '2', name], capture_output=True)
    print('FAILED ' + ', '.join(failed) if failed else 'all suites passed')
    return bool(failed)


if __name__ == '__main__':
    raise SystemExit(main())
