"""Visible Chromium against staged Mission Control and real disposable SQL."""

from contextlib import asynccontextmanager
import json
import uuid
from unittest.mock import AsyncMock, patch


async def exercise(sid, owner, other, password, candidate, task, assets, output):
    from api.main import app
    from integration.mission_browser import loopback_server, with_staged_dashboard
    from memory.team_tasks import ConflictDisposition, TeamStore
    from orchestrator.team_coordinator import TeamCoordinator
    from playwright.async_api import async_playwright, expect
    from starlette.responses import JSONResponse

    team_path = f'/api/team/{sid}'
    disposition_path = f'{team_path}/evidence-conflicts/{candidate["id"]}/disposition'
    errors = []

    async def restricted(scope, receive, send):
        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})
            return
        if scope['method'] not in {'GET', 'HEAD'} and (scope['method'], scope['path']) not in {
            ('POST', '/api/login'), ('POST', disposition_path),
        }:
            await JSONResponse({'detail': 'Outside browser fixture'}, status_code=405)(scope, receive, send)
            return
        await app(scope, receive, send)

    @asynccontextmanager
    async def server():
        with patch('api.main.MISSION_CONTROL_BUILD', assets):
            async with loopback_server(with_staged_dashboard(restricted, assets)) as base:
                yield base

    async def login(page, base, account):
        await page.goto(base + '/login?next=mission')
        await page.get_by_label('Username').fill(account)
        await page.get_by_label('Password').fill(password)
        await page.get_by_role('button', name='Sign In').click()
        await page.wait_for_url('**/dashboard*')

    async def inspect(page, base):
        await page.goto(base + '/dashboard?sid=' + sid)
        await page.get_by_role('link', name='Investigation', exact=True).click()
        await page.get_by_role('button', name='HTTP 200 / 403', exact=False).click()
        return page.get_by_role('dialog')

    async with async_playwright() as runtime:
        browser = await runtime.chromium.launch(headless=False, chromium_sandbox=True,
                                               args=['--disable-background-networking'])
        try:
            async with server() as base:
                context = await browser.new_context()
                await context.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/') else route.abort())
                page = await context.new_page()
                page.on('pageerror', lambda error: errors.append(str(error)))
                await login(page, base, owner)
                await page.goto(f'{base}/mission-workspace?sid={sid}&view=reviews')
                await expect(page.get_by_role('heading', name='Open evidence conflicts', exact=True)).to_be_visible()
                await expect(page.get_by_text('Compare the conflicting retained observations', exact=True)).to_be_visible()
                for ref in candidate['evidence_references']:
                    await expect(page.get_by_text(ref, exact=True).first).to_be_visible()
                await page.screenshot(path=output / 'vnext-open-evidence-conflict.png')
                dialog = await inspect(page, base)
                for ref in candidate['evidence_references']:
                    await expect(dialog.get_by_text(ref, exact=False).first).to_be_visible()
                for when in candidate['observed_at']:
                    await expect(dialog.get_by_text(when, exact=False).first).to_be_visible()
                for message in (candidate['reason'], candidate['uncertainty'], 'Queued'):
                    await expect(dialog.get_by_text(message, exact=True)).to_be_visible()

                # Simulate two open editors racing on the same candidate.
                await TeamStore().dispose_conflict(sid, owner, candidate['id'], ConflictDisposition(
                    request_id=uuid.uuid4(), expected_revision=2, disposition='explained', reason='Concurrent fixture editor'))
                draft = 'Preserve this draft after revision conflict'
                await dialog.get_by_label('Disposition reason').fill(draft)
                async with page.expect_response(lambda response: response.url.endswith(disposition_path)) as denied:
                    await dialog.get_by_role('button', name='Save conflict disposition').click()
                assert (await denied.value).status == 409
                await expect(dialog.get_by_role('status')).to_contain_text('Your draft remains here')
                await expect(dialog.get_by_label('Disposition reason')).to_have_value(draft)

                async def review(actor, prompt, system):
                    payload = json.loads(prompt)
                    refs = [entry['id'] for entry in payload['saved_observations']]
                    assert set(refs) == set(candidate['evidence_references'])
                    return {'success': True, 'content': json.dumps({'correlations': [{
                        'finding': 'A session-state control is missing', 'evidence_references': refs,
                        'disposition': 'inconclusive',
                        **({'prior_claim_indices': [1]} if payload['unverified_prior_claims'] else {}),
                    }]})}

                with (patch('llm.pool_manager.pool_manager.query', AsyncMock(side_effect=review)) as model,
                      patch('memory.worker_jobs.worker_jobs.execute', AsyncMock()) as worker):
                    result = await TeamCoordinator().run_internal(sid, owner, [task['id']])
                    assert list(result['states'].values()) == ['analyzed', 'analyzed']
                    assert model.await_count == 2
                    replay = await TeamCoordinator().run_internal(sid, owner, [task['id']])
                    assert replay == result and model.await_count == 2
                    worker.assert_not_awaited()

                dialog = await inspect(page, base)
                await expect(dialog.get_by_text('Analyzed', exact=True)).to_be_visible()
                await dialog.get_by_label('Disposition reason').fill('Independent challenge retained uncertainty')
                async with page.expect_response(lambda response: response.url.endswith(disposition_path)) as saved:
                    await dialog.get_by_role('button', name='Save conflict disposition').click()
                assert (await saved.value).status == 200
                await expect(dialog.get_by_role('status')).to_contain_text('Disposition saved')
                await expect(dialog.get_by_text('Independent challenge retained uncertainty', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'conflict-browser.png')
                await context.close()
            async with server() as base:
                context = await browser.new_context()
                await context.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/') else route.abort())
                page = await context.new_page()
                page.on('pageerror', lambda error: errors.append(str(error)))
                await login(page, base, owner)
                dialog = await inspect(page, base)
                await expect(dialog.get_by_text('Independent challenge retained uncertainty', exact=True)).to_be_visible()
                await expect(dialog.get_by_text('Analyzed', exact=True)).to_be_visible()
                await context.close()
                other_context = await browser.new_context()
                await other_context.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/') else route.abort())
                other_page = await other_context.new_page()
                await login(other_page, base, other)
                foreign = await other_page.request.get(base + team_path)
                assert foreign.status == 404
                assert candidate['id'] not in await foreign.text()
                await other_context.close()
            assert not errors, errors
            (output / 'conflict-browser.json').write_text(json.dumps({
                'chromium': browser.version, 'headless': False, 'sandbox': True, 'stale_response': 409,
                'foreign_response': 404, 'mock_model_calls': 2, 'review_states': result['states'],
                'workspace_rendered_open_conflict_with_both_citations': True,
                'disposition_persisted_after_server_restart': True, 'page_errors': errors,
            }, indent=2) + '\n')
        finally:
            await browser.close()
