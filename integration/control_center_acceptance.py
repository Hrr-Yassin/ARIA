"""Visible-Chromium acceptance of Mission Control (Control Center, topology, controls) on a disposable stack.

A disposable rootless PostgreSQL container and this checkout's real API serve a fresh owner. No
provider, worker or lab target is contacted: the database holds no OpenRouter key and no worker is
configured, so provider and runtime unavailability are shown exactly as the backend reports them.
The configured model stays deepseek/deepseek-v4-flash on OpenRouter; nothing is substituted.

    python -m integration.control_center_acceptance [--headless] --out DIR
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
import urllib.error
import urllib.request
import uuid
from pathlib import Path

PODMAN, IMAGE, ROLE, DB = '/usr/bin/podman', 'docker.io/library/postgres:16.6', 'aria_fixture', 'aria_control_test'
HERE = Path(__file__).resolve()
TREE = HERE.parents[1]
OWNER = 'mission-owner'
LAB = '192.168.77.20'


async def create_owner() -> None:
    from alembic import command as alembic
    from alembic.config import Config
    from memory.database_models import User, UserRole, async_session
    from security.credentials import hash_password
    await asyncio.to_thread(alembic.upgrade, Config('alembic.ini'), 'head')
    async with async_session() as db:
        db.add(User(id=str(uuid.uuid4()), username=OWNER, password_hash=hash_password(os.environ['ACCEPTANCE_PASSWORD']),
                    role=UserRole.ADMIN))
        await db.commit()


class Api:
    def __init__(self, port: int):
        self.base, self.token = f'http://127.0.0.1:{port}', ''

    def call(self, method: str, path: str, body=None):
        request = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                         headers={'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + self.token} if self.token else {})})
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:
                return answer.status, json.loads(answer.read() or b'null')
        except urllib.error.HTTPError as error:
            try:
                return error.code, json.loads(error.read() or b'null')
            except ValueError:
                return error.code, None


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def seed(api: Api, results: dict) -> dict:
    """Engagements, profiles and tasks through the public HTTP interface, as the owner would."""
    checks = results['api']
    status, created = api.call('POST', '/api/session/new', {'target': LAB, 'name': 'Lab VM acceptance',
                                                            'scope': {'targets': [LAB], 'exclusions': []}})
    lab = created.get('session_id') or created.get('id')
    presets = api.call('GET', '/api/engagements/profile-presets')[1]
    profile = dict(presets['modes']['private_lab']['profiles']['standard'])
    profile.update(targets=[LAB], inventory=[LAB], ports=[80, 443],
                   ownership_statement='The owner operates this isolated laboratory VM and authorizes testing of it.',
                   isolation={'network_isolated': True, 'description': 'aria-lab host-only network'})
    status_profile, saved = api.call('PUT', f'/api/engagements/{lab}/profile',
                                     {'expected_revision': 0, 'reason': 'Acceptance Lab profile', 'profile': profile})
    checks['lab_profile'] = {'status': status_profile, 'default_model_budget': (saved or {}).get('default_model_budget')}
    ids = {}
    plan = [('recon', 'Enumerate HTTP services exposed by the lab VM', []),
            ('scan', 'Confirm open TCP services on approved ports', ['recon']),
            ('web_intel', 'Map the web application structure', ['recon']),
            ('vuln', 'Assess exposed services for known weaknesses', ['scan']),
            ('correlation', 'Correlate service and application observations', ['vuln', 'web_intel']),
            ('report', 'Prepare the evidence-linked report draft', ['correlation'])]
    for role, objective, deps in plan:
        status_task, event = api.call('POST', f'/api/team/{lab}/tasks', {'request_id': str(uuid.uuid4()), 'task': {
            'owner_role': role, 'objective': objective, 'expected_output': 'Evidence-linked observations',
            'completion_criteria': ['Cite evidence or state uncertainty'], 'dependencies': [ids[d] for d in deps]}})
        ids[role] = event['entity_id'] if status_task == 200 else None
    duplicate = api.call('POST', f'/api/team/{lab}/tasks', {'request_id': str(uuid.uuid4()), 'task': {
        'owner_role': 'recon', 'objective': '  enumerate HTTP services exposed by the LAB vm ', 'expected_output': 'Evidence-linked observations',
        'completion_criteria': ['Cite evidence or state uncertainty']}})
    checks['duplicate_task'] = {'status': duplicate[0], 'code': (duplicate[1] or {}).get('detail', {}).get('code'),
                                'existing_is_recon': (duplicate[1] or {}).get('detail', {}).get('existing_task_id') == ids['recon']}
    checks['tasks_created'] = sum(1 for value in ids.values() if value)
    status, created = api.call('POST', '/api/session/new', {'target': '10.20.0.5', 'name': 'Client pentest (no model sharing)',
                                                            'scope': {'targets': ['10.20.0.5'], 'exclusions': []}})
    pentest = created.get('session_id') or created.get('id')
    now = time.time()
    stamp = lambda offset: time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(now + offset))
    pentest_profile = dict(presets['modes']['authorized_pentest']['profiles']['standard'])
    pentest_profile.update(targets=['10.20.0.5'], exclusions=[], authorization_reference='SOW-ACCEPTANCE-1', authorized_by='Fixture client',
                           authorization_document_sha256='b' * 64, valid_from=stamp(-3600), valid_until=stamp(86400 * 3),
                           rules_of_engagement='Fixture only: no traffic is sent in this acceptance run.', exclusions_reviewed=True)
    checks['pentest_profile'] = api.call('PUT', f'/api/engagements/{pentest}/profile',
                                         {'expected_revision': 0, 'reason': 'Acceptance pentest profile', 'profile': pentest_profile})[0]
    status_accounting, accounting = api.call('GET', f'/api/mission/{pentest}/accounting')
    checks['pentest_accounting'] = {'status': status_accounting,
                                    'reasons': ((accounting or {}).get('admission') or {}).get('reasons')}
    # Bug Bounty: a fictitious program policy imported as text (nothing is fetched or tested).
    status, created = api.call('POST', '/api/session/new', {'target': 'app.bounty-fixture.test', 'name': 'Bounty program (fixture)',
                                                            'scope': {'targets': ['app.bounty-fixture.test'], 'exclusions': []}})
    bounty = created.get('session_id') or created.get('id')
    text = ('# In scope\napp.bounty-fixture.test\n# Out of scope\nadmin.bounty-fixture.test\n'
            '# Eligible issue classes\nBroken access control\n# Automation restrictions\nAt most 2 requests per second\n')
    status_import, imported = api.call('POST', f'/api/programs/{bounty}/import-text', {
        'name': 'Fixture Bounty Program', 'source_url': 'https://bounty-fixture.test/policy', 'text': text, 'program_type': 'paid_bounty'})
    status_history, history = api.call('GET', f'/api/programs/{bounty}/history')
    checks['bounty_program'] = {'import': status_import, 'history': status_history,
                                'snapshots': sum(1 for item in (history or {}).get('history', []) if item['type'] == 'program_policy_snapshot'),
                                'state': ((history or {}).get('policy') or {}).get('state')}
    status_policy, policy = api.call('GET', f'/api/engagements/{lab}/policy')
    checks['lab_policy'] = {'status': status_policy, 'summary': (policy or {}).get('summary'),
                            'worker_status': (policy or {}).get('worker_status'),
                            'model': {'decision': ((policy or {}).get('model') or {}).get('decision'),
                                      'reasons': [r['code'] for r in ((policy or {}).get('model') or {}).get('reasons', [])]}}
    status_ready, ready = api.call('GET', f'/api/sessions/{lab}/tool-readiness')
    checks['lab_readiness'] = {'status': status_ready, 'lifecycle_summary': (ready or {}).get('lifecycle_summary')}
    checks['campaign_absent_controls'] = {name: control['allowed'] for name, control in
                                          (api.call('GET', f'/api/pentest/{lab}/campaign/health?include_absence=true')[1] or {}).get('controls', {}).items()}
    return {'lab': lab, 'pentest': pentest, 'bounty': bounty, 'tasks': ids}


async def browse(base: str, password: str, sessions: dict, out: Path, headless: bool, results: dict) -> None:
    from playwright.async_api import async_playwright
    ui, errors = results['ui'], results['console_errors']
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=headless)
        page = await browser.new_page(viewport={'width': 1440, 'height': 1000}, color_scheme='dark')
        page.on('console', lambda message: errors.append(message.text[:300]) if message.type == 'error' else None)
        page.on('pageerror', lambda error: errors.append('pageerror: ' + str(error)[:300]))
        page.on('response', lambda response: results['failed_responses'].append(
            f'{response.status} {response.request.method} {response.url.split("?")[0].replace(base, "")}') if response.status >= 400 else None)

        async def shot(name: str, locator=None):
            path = out / f'{name}.png'
            if locator is not None:
                await locator.screenshot(path=str(path))
            else:
                await page.screenshot(path=str(path), full_page=True)
            ui.setdefault('screenshots', []).append(path.name)

        async def ready(view: str, sid: str):
            await page.goto(f'{base}/dashboard?view={view}&sid={sid}')
            await page.wait_for_selector('body[data-mission-ready="true"]', timeout=30000)

        async def campaign_state(expected: set[str], timeout: float = 60) -> str:
            deadline, state = time.time() + timeout, ''
            while time.time() < deadline:
                await page.click('#refresh-mission')
                await page.wait_for_timeout(1200)
                label = await page.locator('.lifecycle-card .lifecycle-head .badge').first.text_content() or ''
                state = label.replace('Campaign · ', '').strip().lower().replace(' ', '_')
                if state in expected:
                    return state
            return state

        async def offered() -> list[str]:
            return sorted(await page.locator('.control-toolbar [data-control]').evaluate_all('nodes => nodes.map(n => n.dataset.control)'))

        async def confirm(control: str):
            await page.click(f'.control-toolbar [data-control="{control}"]')
            await page.locator('#inspector .inspector-body button.button').last.click()

        await page.goto(base + '/login?next=mission')
        await page.fill('#username', OWNER)
        await page.fill('#password', password)
        await page.click('#login-btn')
        await page.wait_for_url('**/dashboard**', timeout=30000)
        ui['login'] = 'passed'

        lab = sessions['lab']
        await ready('control', lab)
        await page.wait_for_selector('.policy-grid .policy-tile', timeout=30000)
        await page.wait_for_selector('.adapter-row', timeout=30000)
        ui['policy_tiles'] = await page.locator('.policy-grid .policy-tile').count()
        ui['decision_rows'] = await page.locator('.decision-row').count()
        ui['adapter_rows'] = await page.locator('.adapter-row').count()
        ui['adapter_lifecycles'] = sorted(set(await page.locator('.adapter-row').evaluate_all('n => n.map(x => x.dataset.lifecycle)')))
        ui['offered_without_campaign'] = await offered()
        await shot('01-control-center-dark')
        await page.locator('.decision-chips .chip[data-state="denied"]').click()
        await page.wait_for_timeout(300)
        ui['denied_rows'] = await page.locator('.decision-row').count()
        await shot('02-denied-operations', page.locator('.card:has(.decision-chips)'))
        await page.locator('.decision-row').first.click()
        await page.wait_for_selector('#inspector[open] .reason-list', timeout=10000)
        ui['denial_reason_text'] = (await page.locator('#inspector .reason-copy strong').first.text_content() or '')[:160]
        await shot('03-denial-reason', page.locator('#inspector'))
        await page.click('#inspector .inspector-heading button')

        # Campaign lifecycle through the controls the backend declares.
        await page.click('.control-toolbar [data-control="start"]')
        await page.select_option('.start-form select >> nth=0', 'http_check')
        await page.fill('.start-form input[type=number] >> nth=0', '3')
        await page.click('.start-form button[type=submit]')
        transitions = {'start': await campaign_state({'scheduled', 'starting', 'running', 'paused'})}
        transitions['offered_after_start'] = await offered()
        await shot('04-campaign-started', page.locator('.lifecycle-card'))
        if 'pause' in transitions['offered_after_start']:
            await confirm('pause')
            transitions['pause'] = await campaign_state({'paused'})
            transitions['offered_when_paused'] = await offered()
            await shot('05-campaign-paused', page.locator('.lifecycle-card'))
        if 'resume' in await offered():
            await confirm('resume')
            transitions['resume'] = await campaign_state({'scheduled', 'starting', 'running'})
        if 'cancel' in await offered():
            await confirm('cancel')
            transitions['cancel'] = await campaign_state({'cancelled', 'stopped', 'failed', 'completed'}, timeout=90)
            transitions['offered_when_ended'] = await offered()
        if 'restart' in await offered():
            await confirm('restart')
            transitions['restart'] = await campaign_state({'scheduled', 'starting', 'running', 'paused'})
            await shot('06-campaign-restarted', page.locator('.lifecycle-card'))
        ui['campaign'] = transitions

        await ready('agents', lab)
        await page.wait_for_selector('.topology svg .topology-node', timeout=30000)
        ui['topology_nodes'] = await page.locator('.topology-node').count()
        ui['topology_links'] = await page.locator('.topology-link').count()
        ui['topology_dependency_links'] = await page.locator('.topology-link.is-dependency').count()
        await shot('07-agent-topology', page.locator('#live-topology'))
        await page.locator('.topology-node[role="button"]').first.click()
        await page.wait_for_selector('#inspector[open]', timeout=10000)
        ui['topology_inspector_title'] = await page.locator('#inspector-title').text_content()
        await shot('08-role-details', page.locator('#inspector'))
        await page.click('#inspector .inspector-heading button')

        await page.evaluate("""() => {
          const key = 'aria.mission.preferences'
          const saved = JSON.parse(localStorage.getItem(key) || '{}')
          localStorage.setItem(key, JSON.stringify({ ...saved, theme: 'light' }))
        }""")
        await ready('control', sessions['pentest'])
        await page.wait_for_selector('.policy-grid .policy-tile', timeout=30000)
        ui['light_theme'] = await page.evaluate("document.documentElement.dataset.theme")
        ui['pentest_provider_reasons'] = await page.locator('.card:has(h2:text("Model provider")) .reason-copy code').all_text_contents()
        await shot('09-control-center-light-pentest')
        await ready('control', sessions['bounty'])
        await page.wait_for_selector('.program-card .program-steps li', timeout=30000)
        ui['bounty_steps_done'] = await page.locator('.program-card .program-steps li.is-done strong').all_text_contents()
        ui['bounty_has_lab_card'] = await page.locator('.card:has(h2:text("Bug Bounty program"))').count()
        await shot('10-bug-bounty-program', page.locator('.program-card'))
        await ready('control', lab)
        await page.wait_for_selector('.policy-grid .policy-tile', timeout=30000)
        ui['lab_shows_program_card'] = await page.locator('.program-card').count()
        # Narrow (phone) layout: nothing may overflow horizontally.
        await page.set_viewport_size({'width': 390, 'height': 844})
        await ready('control', lab)
        await page.wait_for_selector('.policy-grid .policy-tile', timeout=30000)
        ui['narrow_overflow_px'] = await page.evaluate('document.scrollingElement.scrollWidth - window.innerWidth')
        await shot('11-control-center-narrow')
        await ready('agents', lab)
        await page.wait_for_selector('.topology svg .topology-node', timeout=30000)
        ui['narrow_topology_overflow_px'] = await page.evaluate('document.scrollingElement.scrollWidth - window.innerWidth')
        await shot('12-topology-narrow', page.locator('#live-topology'))
        await browser.close()


def main(out: Path, headless: bool) -> int:
    from cryptography.fernet import Fernet
    out.mkdir(parents=True, exist_ok=True)
    name = 'aria-control-' + uuid.uuid4().hex[:8]
    db_password, password = secrets.token_hex(20), secrets.token_urlsafe(24)    # random, never printed
    results: dict = {'image': IMAGE, 'api': {}, 'ui': {}, 'console_errors': [], 'failed_responses': [], 'provider_calls': 0, 'worker_calls': 0}
    service = None
    subprocess.run([PODMAN, 'run', '--detach', '--pull=never', '--name', name, '-p', '127.0.0.1::5432', '-e', f'POSTGRES_USER={ROLE}',
                    '-e', 'POSTGRES_PASSWORD', '-e', f'POSTGRES_DB={DB}', IMAGE], check=True, capture_output=True,
                   env={**os.environ, 'POSTGRES_PASSWORD': db_password})
    try:
        db_port = subprocess.run([PODMAN, 'port', name, '5432/tcp'], check=True, capture_output=True, text=True).stdout.strip().split(':')[-1]
        for _ in range(80):
            time.sleep(0.5)
            if subprocess.run([PODMAN, 'exec', name, 'psql', '-U', ROLE, '-d', DB, '-c', 'select 1'], capture_output=True).returncode == 0:
                break
        time.sleep(2)
        port = free_port()
        with tempfile.TemporaryDirectory() as home:
            env = {'PATH': os.environ['PATH'], 'HOME': home, 'LANG': 'C.UTF-8',
                   'DATABASE_URL': f'postgresql+asyncpg://{ROLE}:{db_password}@127.0.0.1:{db_port}/{DB}',
                   'REDIS_URL': 'redis://127.0.0.1:1/0', 'SECRET_KEY': secrets.token_hex(32), 'FERNET_KEY': Fernet.generate_key().decode(),
                   'KALI_AGENT_TOKEN': secrets.token_hex(32),    # required setting; no worker URL is configured
                   'LLM_ROUTING': 'cloud', 'OPENROUTER_MODEL': 'deepseek/deepseek-v4-flash', 'REPORT_OUTPUT_DIR': home,
                   'ACCEPTANCE_PASSWORD': password, 'PYTHONPATH': str(TREE)}
            owner = subprocess.run([sys.executable, str(HERE), '--create-owner'], cwd=TREE, env=env, capture_output=True, text=True)
            if owner.returncode:
                raise SystemExit('Owner creation failed: ' + owner.stderr[-1500:])
            service = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'api.main:app', '--host', '127.0.0.1', '--port', str(port),
                                        '--workers', '1', '--log-level', 'warning'], cwd=TREE, env=env,
                                       stdout=open(out / 'api.log', 'w'), stderr=subprocess.STDOUT)
            api = Api(port)
            for _ in range(120):
                try:
                    with urllib.request.urlopen(api.base + '/api/health', timeout=2) as answer:
                        results['build'] = answer.headers.get('x-aria-build')
                        break
                except OSError:
                    time.sleep(0.5)
            status, answer = api.call('POST', '/api/login', {'username': OWNER, 'password': password})
            api.token = answer['token']
            results['api']['login'] = status
            sessions = seed(api, results)
            asyncio.run(browse(api.base, password, sessions, out, headless, results))
            results['api']['campaigns'] = api.call('GET', f"/api/mission/{sessions['lab']}/campaigns")[1]
    finally:
        if service is not None:
            service.terminate()
            try:
                service.wait(20)
            except subprocess.TimeoutExpired:
                service.kill()
        subprocess.run([PODMAN, 'rm', '-f', name], capture_output=True)
    (out / 'results.json').write_text(json.dumps(results, indent=2, default=str))
    print(json.dumps(results, indent=2, default=str))
    return 0


if __name__ == '__main__':
    if '--create-owner' in sys.argv:
        sys.path.insert(0, str(TREE))
        asyncio.run(create_owner())
        raise SystemExit(0)
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--headless', action='store_true')
    arguments = parser.parse_args()
    raise SystemExit(main(arguments.out, arguments.headless))
