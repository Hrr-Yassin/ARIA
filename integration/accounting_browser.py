"""Verify Mission Control accounting in visible Chromium on the disposable SQL fixture."""
from contextlib import asynccontextmanager
import json
from pathlib import Path


@asynccontextmanager
async def accounting_browser(sid: str, owner: str, password: str, assets: Path, output: Path):
    from playwright.async_api import async_playwright, expect
    from starlette.responses import JSONResponse

    from api.main import app
    from integration.mission_browser import loopback_server, with_staged_dashboard

    async def restricted(scope, receive, send):
        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})
        elif scope['method'] in ('GET', 'HEAD') or (scope['method'], scope['path']) == ('POST', '/api/login'):
            await app(scope, receive, send)
        else:
            await JSONResponse({'detail': 'Outside accounting browser fixture'}, status_code=405)(scope, receive, send)

    errors, checks = [], []
    async with (loopback_server(with_staged_dashboard(restricted, assets)) as base,
                async_playwright() as runtime):
        browser = await runtime.chromium.launch(headless=False, chromium_sandbox=True,
                                               args=['--disable-background-networking'])
        try:
            context = await browser.new_context(viewport={'width': 1440, 'height': 1050}, locale='en-US')
            await context.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/')
                                else route.abort())
            page = await context.new_page()
            page.on('pageerror', lambda error: errors.append(str(error)))
            await page.goto(base + '/login?next=mission')
            await page.get_by_label('Username').fill(owner)
            await page.get_by_label('Password').fill(password)
            await page.get_by_role('button', name='Sign In').click()
            await page.wait_for_url('**/dashboard*')

            async def check(settled: bool):
                async with page.expect_response(lambda response: response.url == base + f'/api/mission/{sid}/accounting') as loaded:
                    await page.goto(base + '/dashboard?sid=' + sid)
                response = await loaded.value
                assert response.status == 200 and response.headers.get('cache-control') == 'no-store'
                if not settled:
                    blockers = page.locator('section').filter(has=page.get_by_role('heading', name='Current blockers'))
                    await expect(blockers.get_by_text('A provider attempt had unknown usage. Accounting stopped.')).to_be_visible()
                await page.get_by_role('link', name='Analytics', exact=True).click()
                limits = page.locator('section').filter(has=page.get_by_role('heading', name='Engagement limits and admission'))
                await expect(limits.get_by_text('Admission undetermined' if settled else 'Admission blocked', exact=True)).to_be_visible()

                async def field(scope, label, value):
                    item = scope.get_by_text(label, exact=True)
                    await expect(item.locator('xpath=following-sibling::dd[1]')).to_have_text(value)

                await field(limits, 'Cost reservation headroom', '$0.049685')
                await field(limits, 'Accounted cost subtotal', '$0.000315' if settled else '$0.00')
                await field(limits, 'Attempts originally missing cost', '1')
                await page.get_by_role('button', name='deepseek/deepseek-v4-flash', exact=False).click()
                dialog = page.get_by_role('dialog')
                await field(dialog, 'Failure reason', 'Rate limited')
                await field(dialog, 'Provider-reported cost', 'Unknown')
                await field(dialog, 'Provider-reported tokens', 'Unknown')
                await field(dialog, 'Reconciliation', 'Owner estimate recorded' if settled else 'No reconciliation recorded')
                if settled:
                    await field(dialog, 'Owner-estimated cost', '$0.000315')
                    await field(dialog, 'Owner-estimated tokens', '10,797')
                label = 'after-estimate' if settled else 'before-estimate'
                await page.screenshot(path=output / (label + '.png'))
                checks.append(label)

            yield check
            assert not errors, errors
            (output / 'accounting-browser.json').write_text(json.dumps({
                'fixture': 'Real FastAPI and disposable PostgreSQL', 'chromium': browser.version,
                'headless': False, 'sandbox': True, 'checks': checks, 'page_errors': errors,
            }, indent=2) + '\n', encoding='utf-8')
        finally:
            await browser.close()
