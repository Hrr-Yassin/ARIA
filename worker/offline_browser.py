"""Render captured pages with no network and report the requests they would make.

Runs alone inside a bubblewrap sandbox without network, project files or secrets, so it
imports nothing from ARIA. Two independent layers keep page code away from any target:
the kernel gives this process no route, and every request is either answered from a
verified receipt or aborted. Clicks and form submissions therefore change nothing.
Only names leave this process: request bodies and typed values are never reported.
"""
import asyncio
import json
import re
import sys
from urllib.parse import parse_qsl, urlsplit

PAGE_SECONDS = 9.0
MAX_ATTEMPTS = 300
FIELD = re.compile(r'[A-Za-z0-9_.\[\]-]{1,64}')
DROPPED_HEADERS = {'content-length', 'transfer-encoding', 'content-encoding', 'connection', 'set-cookie',
                   'strict-transport-security', 'location', 'refresh', 'report-to', 'reporting-endpoints', 'nel',
                   'content-security-policy-report-only'}

COLLECT = """() => {
  const out = [];
  for (const e of [...document.querySelectorAll('a[href],area[href],[data-href],[data-url],[src]')].slice(0, 300)) {
    const v = e.getAttribute('href') || e.getAttribute('data-href') || e.getAttribute('data-url') || e.getAttribute('src');
    if (v) out.push(['GET', v, [], document.baseURI]);
  }
  for (const f of [...document.forms].slice(0, 20))
    out.push([(f.getAttribute('method') || 'get').toUpperCase(), f.getAttribute('action') || document.URL,
              [...f.elements].map(e => e.name || '').filter(Boolean).slice(0, 30), document.baseURI]);
  return out;
}"""
CLICK = """async () => {
  const seen = document.querySelectorAll('button,input[type=button],input[type=submit],[role=button],[role=tab],[onclick],summary,a[href^="#"],a:not([href]),[data-href],[data-url],[data-action]');
  for (const e of [...seen].slice(0, 20)) { try { e.click() } catch (_) {} await new Promise(r => setTimeout(r, 40)) }
}"""
SUBMIT = """async () => {
  for (const f of [...document.forms].slice(0, 8)) {
    for (const e of [...f.elements].slice(0, 30)) { try {
      if (e.type === 'checkbox' || e.type === 'radio') e.checked = true;
      else if (e.tagName === 'SELECT') { if (e.options.length) e.selectedIndex = e.options.length - 1 }
      else if (['text','search','password','textarea','url','tel',''].includes(e.type)) e.value = e.value || (e.type === 'url' ? 'http://aria.invalid/' : 'aria');
      else if (e.type === 'email') e.value = e.value || 'aria@aria.invalid';
      else if (e.type === 'number' || e.type === 'range') e.value = e.value || '1';
      else if (e.type === 'date') e.value = e.value || '2000-01-01';
    } catch (_) {} }
    try { f.noValidate = true; f.requestSubmit() } catch (_) {}
    await new Promise(r => setTimeout(r, 60));
  }
}"""


def isolated() -> bool:
    """True only when this process has no interface except a private loopback."""
    with open('/proc/self/net/dev') as handle:
        names = {line.split(':', 1)[0].strip() for line in handle if ':' in line}
    return names <= {'lo'}


def field_names(request) -> list:
    try:
        body = request.post_data or ''
    except Exception:
        return []
    if body[:1] in '{[' and body:
        try:
            value = json.loads(body[:20000])
            names = list(value) if isinstance(value, dict) else []
        except ValueError:
            names = []
    elif 'form-data; name=' in body:
        names = re.findall(r'form-data; name="([^"]{1,64})"', body)
    else:
        names = [name for name, _ in parse_qsl(body[:4000])]
    return [name for name in names if isinstance(name, str) and FIELD.fullmatch(name)][:30]


def lookup(responses: dict, url: str, kind: str):
    parts = urlsplit(url)
    key = f'{parts.scheme}://{parts.netloc}' + ((parts.path or '/').rstrip('/') or '/')
    found = responses.get(key + ('?' + parts.query if parts.query else ''))
    if found is None and kind == 'script':  # cache-busting query on an otherwise captured script
        found = responses.get(key)
    return found


async def render(browser, page_url: str, responses: dict, attempts: list) -> str:
    context = await browser.new_context(service_workers='block', accept_downloads=False, permissions=[])
    phase, opened, seen = ['load'], [False], set()

    def record(method, url, kind, fields):
        if not isinstance(url, str) or len(url) > 2000 or len(attempts) >= MAX_ATTEMPTS:
            return
        entry = {'method': method, 'url': url, 'kind': kind, 'trigger': phase[0], 'page': page_url,
                 'fields': fields, 'answered': lookup(responses, url, kind) is not None}
        identity = (method, url, tuple(fields))
        if identity not in seen:
            seen.add(identity)
            attempts.append(entry)

    async def route(request_route):
        request = request_route.request
        try:
            kind = request.resource_type
            record(request.method, request.url, kind, field_names(request))
            answer = lookup(responses, request.url, kind) if request.method == 'GET' else None
            if request.is_navigation_request():
                main = request.frame == page.main_frame
                if main and (opened[0] or request.url != page_url):
                    answer = None  # stay on the captured page: redirects and link clicks are only observed
                elif main:
                    opened[0] = True
            if answer is None:
                # 'aborted' leaves the current document in place; 'blockedbyclient' replaces it with an error page.
                await request_route.abort('aborted' if request.is_navigation_request() else 'blockedbyclient')
                return
            headers = {key: value for key, value in answer['headers'].items() if key.lower() not in DROPPED_HEADERS}
            await request_route.fulfill(status=answer['status'], headers=headers, body=answer['body'])
        except Exception:
            try:
                await request_route.abort('blockedbyclient')
            except Exception:
                pass

    async def websocket(socket_route):
        record('WEBSOCKET', socket_route.url, 'websocket', [])
        await socket_route.close()

    await context.route('**/*', route)
    await context.route_web_socket('**/*', websocket)
    page = await context.new_page()
    # Requests Playwright reports without routing (for example beacons) are still observed.
    context.on('request', lambda request: record(request.method, request.url, request.resource_type, field_names(request)))
    context.on('page', lambda popup: asyncio.ensure_future(popup.close()))
    page.on('dialog', lambda dialog: asyncio.ensure_future(dialog.dismiss()))

    async def collect():
        for method, value, fields, base in await page.evaluate(COLLECT):
            from urllib.parse import urljoin
            record(method if method in {'GET', 'POST'} else 'GET', urljoin(base, value),
                   'link' if not fields and method == 'GET' else 'form', [f for f in fields if FIELD.fullmatch(f)])
    await page.goto(page_url, wait_until='domcontentloaded', timeout=4000)
    await page.wait_for_timeout(700)
    await collect()
    phase[0] = 'click'
    await asyncio.wait_for(page.evaluate(CLICK), 2.5)
    await page.wait_for_timeout(250)
    await collect()
    phase[0] = 'submit'
    await asyncio.wait_for(page.evaluate(SUBMIT), 2)
    await page.wait_for_timeout(250)
    return 'rendered'


async def main(payload: dict) -> dict:
    from playwright.async_api import async_playwright
    attempts, pages = [], []
    async with async_playwright() as playwright:
        version = ''
        for url in payload['pages'][:4]:
            # A hung page cannot affect the next one: each gets its own sandboxed browser.
            browser = await playwright.chromium.launch(headless=True, chromium_sandbox=True, args=[
                '--disable-background-networking', '--disable-component-update', '--disable-domain-reliability',
                '--no-pings', '--disable-sync', '--no-first-run', '--disable-features=Prerender2,SpeculationRulesPrefetchFuture'])
            version = browser.version
            try:
                outcome = await asyncio.wait_for(render(browser, url, payload['responses'], attempts), PAGE_SECONDS)
            except Exception as exc:
                outcome = 'stopped_' + type(exc).__name__[:40]
            pages.append({'url': url, 'outcome': outcome})
            try:
                await asyncio.wait_for(browser.close(), 3)
            except Exception:
                pass  # the sandbox PID namespace ends every process on exit
    return {'engine': 'chromium ' + version, 'pages': pages, 'attempts': attempts}


if __name__ == '__main__':
    if not isolated():
        print(json.dumps({'error': 'network_not_isolated'}))
        sys.exit(3)
    document = json.loads(sys.stdin.buffer.read(40_000_000))
    result = asyncio.run(main(document))
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    import os
    os._exit(0)  # do not wait for a hung browser
