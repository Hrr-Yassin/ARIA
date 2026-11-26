"""Visible-Chromium acceptance of the Mission Control engagement path on a disposable stack.

A researcher selects an engagement, imports a saved HAR capture, catalogs and queues a review of
its evidence, and opens the report draft, following the Overview's next available action. The run
also checks keyboard reachability of that action, session context after a reload, and the link from
an event to its source record.

A disposable rootless PostgreSQL container and this checkout's real API serve a fresh owner. No
provider, worker or lab target is contacted. Running a saved review needs a model, so after the
review is queued through the interface its completion and one observation are written to the
disposable ledger as labelled fixtures; the report draft itself is created through the public API.

    python -m integration.engagement_path_acceptance [--headless] --out DIR
"""
import argparse
import asyncio
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from integration.control_center_acceptance import DB, IMAGE, OWNER, PODMAN, ROLE, Api, free_port

HERE = Path(__file__).resolve()
TREE = HERE.parents[1]
LAB = '192.168.77.20'
HAR = TREE / 'tests' / 'fixtures' / 'mission-synthetic.har'
FIXTURE_LABEL = 'engagement-path acceptance fixture (no model call)'


async def seed_review_outcome(sid: str, task_id: str) -> str:
    """Fixture: the queued review completes and records one observation, as a model-backed run would."""
    from sqlalchemy import func, select
    from memory.database_models import DecisionLog, User, async_session
    async with async_session() as db:
        owner = (await db.execute(select(User.id).where(User.username == OWNER))).scalar_one()
        sequence = (await db.execute(select(func.max(DecisionLog.metadata_['sequence'].as_integer())).where(
            DecisionLog.session_id == sid, DecisionLog.decision_type == 'team_event'))).scalar_one() or 0
        rows = (await db.execute(select(DecisionLog.metadata_).where(DecisionLog.session_id == sid,
            DecisionLog.decision_type == 'team_event'))).scalars().all()
        task = [row['data'] for row in sorted(rows, key=lambda row: row['sequence']) if row['entity_id'] == task_id][-1]
        stamp = datetime.now(timezone.utc).isoformat()
        fid = str(uuid.uuid4())
        events = [('tasks', task_id, {**task, 'state': 'analyzed', 'revision': task['revision'] + 1, 'reason': FIXTURE_LABEL}),
                  ('verification_findings', fid, {'id': fid, 'session_id': sid, 'title': 'Account page response differs by identity',
                   'state': 'observation', 'revision': 1, 'evidence_snapshot': {}, 'evidence_references': [],
                   'hypothesis': FIXTURE_LABEL, 'test': None, 'reproduction': None, 'human_review': None, 'human_signoff': None})]
        for offset, (collection, entity, data) in enumerate(events, start=1):
            db.add(DecisionLog(session_id=sid, user_id=owner, decision_type='team_event', metadata_={
                'id': str(uuid.uuid4()), 'sequence': sequence + offset, 'timestamp': stamp, 'collection': collection,
                'entity_id': entity, 'data': data}))
        await db.commit()
        return fid


def seed(api: Api, results: dict) -> str:
    checks = results['api']
    status, created = api.call('POST', '/api/session/new', {'target': LAB, 'name': 'Saved evidence review',
                                                            'scope': {'targets': [LAB], 'exclusions': []}})
    sid = created.get('session_id') or created.get('id')
    presets = api.call('GET', '/api/engagements/profile-presets')[1]
    profile = dict(presets['modes']['private_lab']['profiles']['standard'])
    profile.update(targets=[LAB], inventory=[LAB], ports=[80, 443],
                   ownership_statement='The owner operates this isolated laboratory VM and authorizes testing of it.',
                   isolation={'network_isolated': True, 'description': 'aria-lab host-only network'})
    checks['session'] = status
    checks['profile'] = api.call('PUT', f'/api/engagements/{sid}/profile',
                                 {'expected_revision': 0, 'reason': 'Acceptance Lab profile', 'profile': profile})[0]
    # A second engagement owned by the same researcher, to prove the selection is explicit.
    checks['other_session'] = api.call('POST', '/api/session/new', {'target': '192.168.77.21', 'name': 'Other engagement',
                                                                    'scope': {'targets': ['192.168.77.21'], 'exclusions': []}})[0]
    return sid


async def browse(base: str, password: str, sid: str, env: dict, api: Api, out: Path, headless: bool, results: dict) -> None:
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
            await (locator.screenshot(path=str(path)) if locator is not None else page.screenshot(path=str(path), full_page=True))
            ui.setdefault('screenshots', []).append(path.name)

        async def path_state() -> dict:
            await page.wait_for_selector('#engagement-path .guide-steps li', timeout=30000)
            steps = await page.locator('#engagement-path .guide-steps li').evaluate_all(
                'nodes => nodes.map(n => [n.dataset.step, n.dataset.state, n.getAttribute("aria-current")])')
            return {'steps': {key: state for key, state, _ in steps}, 'current': [key for key, _, cur in steps if cur == 'step'],
                    'next': (await page.locator('#engagement-path .guide-next strong').text_content() or '').strip()}

        async def overview(expect_current: str | None, expect_next: str = '') -> dict:
            deadline = time.time() + 30
            while True:
                state = await path_state()
                if ((state['current'] or [None])[0] == expect_current and expect_next in state['next']) or time.time() > deadline:
                    return state
                await page.click('#refresh-mission')
                await page.wait_for_timeout(800)

        await page.goto(base + '/login?next=mission')
        await page.fill('#username', OWNER)
        await page.fill('#password', password)
        await page.click('#login-btn')
        await page.wait_for_url('**/dashboard**', timeout=30000)
        await page.wait_for_selector('body[data-mission-ready="true"]', timeout=30000)

        # 1. Select the engagement from the session picker.
        await page.select_option('#session-picker', sid)
        await page.wait_for_function(f'location.search.includes("sid={sid}")', timeout=10000)
        ui['selected'] = await page.locator('#session-picker').input_value() == sid
        ui['start'] = await overview('capture')
        await shot('01-path-new-engagement')

        # 2. Keyboard: Tab reaches the next action, Enter follows it to Traffic.
        reached = 0
        for presses in range(1, 80):
            await page.keyboard.press('Tab')
            if await page.evaluate("document.activeElement?.closest('.guide-next') !== null && document.activeElement.tagName === 'BUTTON'"):
                reached = presses
                break
        ui['keyboard_tabs_to_next_action'] = reached
        await page.keyboard.press('Enter')
        await page.wait_for_function('location.search.includes("view=traffic")', timeout=10000)
        ui['keyboard_followed_to'] = 'traffic'

        # 3. Import the saved capture through Traffic → Import HAR.
        await page.get_by_role('button', name='Import HAR').click()
        await page.set_input_files('#inspector input[type=file]', str(HAR))
        await page.get_by_role('button', name='Save archive').click()
        await page.wait_for_function("document.querySelector('#inspector [role=status]')?.textContent.includes('imported')", timeout=20000)
        ui['import_ack'] = await page.locator('#inspector p[role=status]').last.text_content()
        await page.click('#inspector .inspector-heading button')

        # 4. Overview now points at cataloging the latest capture; the action opens that capture.
        await page.click('#primary-navigation a[href*="dashboard"]:first-child')
        ui['after_import'] = await overview('evidence')
        ui['recent_evidence'] = await page.locator('[data-capture]').count()
        await shot('02-path-capture-imported')
        await page.locator('#engagement-path .guide-next button').click()
        await page.wait_for_selector('#inspector[open]', timeout=10000)
        ui['next_action_opened'] = await page.locator('#inspector-title').text_content()
        await page.get_by_role('button', name='Add capture metadata to evidence').click()
        await page.wait_for_function("document.querySelector('#inspector')?.textContent.includes('Capture metadata cataloged')", timeout=20000)
        await shot('03-capture-cataloged', page.locator('#inspector'))
        await page.click('#inspector .inspector-heading button')

        # 5. Reload: the selected engagement and view survive, and the path advances to review.
        await page.reload()
        await page.wait_for_selector('body[data-mission-ready="true"]', timeout=30000)
        ui['after_reload_session'] = await page.locator('#session-picker').input_value() == sid
        ui['after_catalog'] = await overview('review')

        # 6. Review: the next action leads to Investigation, where the evidence record queues a review.
        await page.locator('#engagement-path .guide-next button').click()
        await page.wait_for_function('location.search.includes("view=investigation")', timeout=10000)
        evidence_card = page.locator('.card:has(h2:text("Evidence catalog"))')
        await evidence_card.locator('button.record').first.click()
        await page.wait_for_selector('#inspector[open] textarea', timeout=10000)
        await page.fill('#inspector textarea', 'Does the saved account response expose data that belongs to another identity?')
        await page.get_by_role('button', name='Queue saved-evidence review').click()
        await page.wait_for_function("document.querySelector('#inspector')?.textContent.includes('Review queued')", timeout=20000)
        await page.click('#inspector .inspector-heading button')
        await page.goto(f'{base}/dashboard?sid={sid}')
        await page.wait_for_selector('body[data-mission-ready="true"]', timeout=30000)
        ui['after_queue'] = await overview('review', 'Run queued reviews')
        ui['awaiting_after_queue'] = await page.locator('[data-awaiting]').evaluate_all('n => n.map(x => x.dataset.awaiting)')
        await shot('04-review-queued')

        # 7. Fixture: the review completes and records one observation; the draft is created through the API.
        team = api.call('GET', f'/api/team/{sid}')[1]
        review = next(task for task in team['tasks'] if task.get('internal_review') == 'analyze')
        seeded = subprocess.run([sys.executable, str(HERE), '--seed-review', sid, review['id']], cwd=TREE, env=env,
                                capture_output=True, text=True)
        if seeded.returncode:
            raise SystemExit('Review fixture failed: ' + seeded.stderr[-1500:])
        finding = seeded.stdout.strip().splitlines()[-1]
        await page.click('#refresh-mission')
        ui['after_review'] = await overview('report', 'Prepare a draft')
        status, draft = api.call('POST', f'/api/report/{sid}/drafts', {'request_id': str(uuid.uuid4()), 'template': 'pentest',
                                                                        'observation_ids': [finding]})
        results['api']['draft'] = {'status': status, 'detail': None if status == 200 else draft}
        await page.click('#refresh-mission')
        ui['with_draft'] = await overview('report', 'Open the report draft')
        ui['awaiting_with_draft'] = await page.locator('[data-awaiting]').evaluate_all('n => n.map(x => x.dataset.awaiting)')

        # 8. Open the report draft from the next action.
        await page.locator('#engagement-path .guide-next button').click()
        await page.wait_for_selector('#inspector[open] .report-file', timeout=20000)
        ui['report_inspector'] = {'title': await page.locator('#inspector-title').text_content(),
                                  'awaiting_signoff': await page.locator('#inspector .badge:has-text("Awaiting report sign-off")').count(),
                                  'files': await page.locator('#inspector .report-file summary').all_text_contents()}
        await shot('05-report-draft', page.locator('#inspector'))
        await page.click('#inspector .inspector-heading button')
        await shot('06-path-overview-final')

        # 9. Events: an event links to the view holding its source record.
        await page.goto(f'{base}/dashboard?view=events&sid={sid}')
        await page.wait_for_selector('body[data-mission-ready="true"]', timeout=30000)
        await page.wait_for_selector('.card button.record', timeout=30000)
        await page.locator('.card button.record').first.click()
        source = page.locator('#inspector button:has-text("Open source record")')
        ui['event_source_link'] = (await source.text_content() or '').strip() if await source.count() else None
        if ui['event_source_link']:
            await source.click()
            await page.wait_for_function('!location.search.includes("view=events")', timeout=10000)
            ui['event_source_view'] = await page.evaluate('new URLSearchParams(location.search).get("view")')

        # 10. Narrow layout and light theme.
        await page.set_viewport_size({'width': 390, 'height': 844})
        await page.goto(f'{base}/dashboard?sid={sid}')
        await page.wait_for_selector('#engagement-path', timeout=30000)
        ui['narrow_overflow_px'] = await page.evaluate('document.scrollingElement.scrollWidth - window.innerWidth')
        await shot('07-path-narrow')
        await browser.close()


def main(out: Path, headless: bool) -> int:
    from cryptography.fernet import Fernet
    out.mkdir(parents=True, exist_ok=True)
    name = 'aria-path-' + uuid.uuid4().hex[:8]
    db_password, password = secrets.token_hex(20), secrets.token_urlsafe(24)    # random, never printed
    results: dict = {'image': IMAGE, 'fixture': FIXTURE_LABEL, 'api': {}, 'ui': {}, 'console_errors': [], 'failed_responses': [],
                     'provider_calls': 0, 'worker_calls': 0}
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
                   'KALI_AGENT_TOKEN': secrets.token_hex(32), 'LLM_ROUTING': 'cloud', 'OPENROUTER_MODEL': 'deepseek/deepseek-v4-flash',
                   'REPORT_OUTPUT_DIR': home, 'ACCEPTANCE_PASSWORD': password, 'PYTHONPATH': str(TREE)}
            owner = subprocess.run([sys.executable, str(TREE / 'integration' / 'control_center_acceptance.py'), '--create-owner'],
                                   cwd=TREE, env=env, capture_output=True, text=True)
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
            sid = seed(api, results)
            try:
                asyncio.run(browse(api.base, password, sid, env, api, out, headless, results))
            except Exception as error:      # keep the partial record; the run is reported as failed
                results['failure'] = f'{type(error).__name__}: {str(error)[:500]}'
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
    return 1 if results.get('failure') or results['console_errors'] or results['failed_responses'] else 0


if __name__ == '__main__':
    if '--seed-review' in sys.argv:
        sys.path.insert(0, str(TREE))
        index = sys.argv.index('--seed-review')
        print(asyncio.run(seed_review_outcome(sys.argv[index + 1], sys.argv[index + 2])))
        raise SystemExit(0)
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--headless', action='store_true')
    arguments = parser.parse_args()
    raise SystemExit(main(arguments.out, arguments.headless))
