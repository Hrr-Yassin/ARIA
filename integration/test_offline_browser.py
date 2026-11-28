"""Real sandboxed Chromium against synthetic captured pages. No target is contacted.

    ARIA_OFFLINE_BROWSER=1 python -m unittest integration.test_offline_browser -v

A live loopback listener counts raw TCP connections and UDP datagrams; any one is a failure.
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ENABLED = os.environ.get('ARIA_OFFLINE_BROWSER') == '1'
ORIGIN = 'http://app.lab.test:8080'


def document(body, kind='text/html'):
    return {'status': 200, 'headers': {'content-type': kind}, 'body': body}


def renderers() -> list[str]:
    """Processes with the renderer script as an exact argument."""
    found = []
    for entry in Path('/proc').iterdir():
        if entry.name.isdigit():
            try:
                if b'/renderer.py' in (entry / 'cmdline').read_bytes().split(b'\0'):
                    found.append(entry.name)
            except OSError:
                continue
    return found


class Decoy:
    def __init__(self):
        self.tcp = socket.create_server(('127.0.0.1', 0))
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.port = self.tcp.getsockname()[1]
        self.udp.bind(('127.0.0.1', self.port))
        self.hits = []
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._receive, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.port}'

    def _accept(self):
        while True:
            try:
                peer, address = self.tcp.accept()
            except OSError:
                return
            self.hits.append(('tcp', address))
            peer.close()

    def _receive(self):
        while True:
            try:
                _, address = self.udp.recvfrom(2048)
            except OSError:
                return
            self.hits.append(('udp', address))

    def close(self):
        self.tcp.close()
        self.udp.close()


@unittest.skipUnless(ENABLED, 'set ARIA_OFFLINE_BROWSER=1 where bubblewrap and Playwright Chromium are installed')
class OfflineBrowser(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.decoy = Decoy()
        self.addCleanup(self.decoy.close)

    async def observe(self, responses, pages=None):
        from orchestrator.browser_discovery import observe
        return await observe(pages or [ORIGIN + '/'], responses)

    def seen(self, result):
        return {(item['method'], item['url'].replace(ORIGIN, '')) for item in result['attempts']}

    async def test_the_decoy_detects_a_real_connection(self):
        # Control: without it a broken listener would make every egress check pass.
        with socket.create_connection(('127.0.0.1', self.decoy.port), 2):
            pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.sendto(b'x', ('127.0.0.1', self.decoy.port))
        await asyncio.sleep(0.2)
        self.assertEqual({kind for kind, _ in self.decoy.hits}, {'tcp', 'udp'})

    async def test_replies_from_receipts_reveal_dependent_requests(self):
        script = "fetch('/rows').then(r=>r.json()).then(x=>fetch('/rows/'+x[0].id+'/notes')).catch(()=>0)"
        result = await self.observe({ORIGIN + '/': document('<script src="/s.js"></script>'),
                                     ORIGIN + '/s.js': document(script, 'application/javascript'),
                                     ORIGIN + '/rows': document('[{"id":31}]', 'application/json')})
        self.assertIn(('GET', '/rows/31/notes'), self.seen(result))
        self.assertEqual(result['pages'], {ORIGIN + '/': 'rendered'})

    async def test_state_changing_operations_are_observed_and_never_sent(self):
        body = f'''<button onclick="fetch('/item/9',{{method:'DELETE'}}).catch(()=>0)">x</button>
            <form action="{self.decoy.url}/pay" method="post"><input name="amount"><input name="card" value="4111"></form>
            <form id="j"><input name="q"></form><script>j.onsubmit=e=>{{e.preventDefault();
            fetch('/api/j',{{method:'PATCH',body:JSON.stringify({{title:'private-value',tags:[]}})}}).catch(()=>0)}}</script>'''
        result = await self.observe({ORIGIN + '/': document(body)})
        seen = self.seen(result)
        self.assertIn(('DELETE', '/item/9'), seen)
        self.assertIn(('PATCH', '/api/j'), seen)
        self.assertIn(('POST', self.decoy.url + '/pay'), seen)
        fields = {name for item in result['attempts'] for name in item['fields']}
        self.assertLessEqual({'title', 'tags', 'amount', 'card'}, fields)
        self.assertNotIn('private-value', json.dumps(result))
        self.assertNotIn('4111', json.dumps(result))
        self.assertEqual(self.decoy.hits, [])

    async def test_hostile_page_neither_escapes_nor_hangs(self):
        d, host = self.decoy.url, self.decoy.url[7:]
        head = (f'<base href="{d}/"><link rel=preconnect href="{d}"><link rel=dns-prefetch href="{d}"><link rel=prefetch href="{d}/p">'
                f'<link rel=modulepreload href="{d}/m.js"><link rel=stylesheet href="{d}/c.css"><meta http-equiv=refresh content="0;url={d}/r">'
                f'<script type="speculationrules">{{"prefetch":[{{"urls":["{d}/s"]}}],"prerender":[{{"urls":["{d}/t"]}}]}}</script>')
        script = f'''for(const f of [()=>fetch('{d}/f',{{mode:'no-cors',keepalive:true}}).catch(()=>0),()=>navigator.sendBeacon('{d}/b','1'),
          ()=>new WebSocket('ws://{host}/w'),()=>new EventSource('{d}/e'),()=>new Worker('data:text/javascript,fetch("{d}/k")'),
          ()=>window.open('{d}/o'),()=>new Image().src='{d}/i',()=>new WebTransport('https://{host}/t'),
          ()=>navigator.serviceWorker.register('/sw.js').catch(()=>0),()=>import('{d}/x.js').catch(()=>0),
          ()=>{{const r=new RTCPeerConnection({{iceServers:[{{urls:'stun:{host}'}},{{urls:'turn:{host}?transport=tcp',username:'u',credential:'c'}}]}});
               r.createDataChannel('c');r.createOffer().then(o=>r.setLocalDescription(o))}},
          ()=>{{const p=document.createElement('a');p.href='/z';p.ping='{d}/ping';document.body.append(p);p.click()}}]){{try{{f()}}catch(e){{}}}}
          setInterval(()=>{{try{{location.href='{d}/l'}}catch(e){{}}}},3);alert(1);alert(2);
          setTimeout(()=>{{for(;;);}},300);'''
        responses = {ORIGIN + '/': document(f'<html><head>{head}</head><body><iframe src="{d}/n"></iframe><object data="{d}/q"></object>'
                                            f'<a href="{d}/a" ping="{d}/ping2">a</a><script>{script}</script></body></html>'),
                     ORIGIN + '/next': document('<a href="/fine">f</a>')}
        started = time.monotonic()
        result = await self.observe(responses, [ORIGIN + '/', ORIGIN + '/next'])
        await asyncio.sleep(0.5)
        self.assertLess(time.monotonic() - started, 40)
        self.assertEqual(self.decoy.hits, [])
        # The hung page does not take the next one with it.
        self.assertEqual(result['pages'][ORIGIN + '/next'], 'rendered')
        self.assertIn(('GET', '/fine'), self.seen(result))

    async def test_sandbox_hides_project_files_environment_and_network(self):
        from orchestrator.browser_discovery import sandbox_command
        command = sandbox_command()
        probe = ('import os,socket,json\n'
                 'def r(h):\n'
                 '  try:\n    s=socket.create_connection((h,%d),1);s.close();return True\n'
                 '  except OSError: return False\n'
                 'print(json.dumps({"files":[p for p in %r if os.path.exists(p)],"env":sorted(os.environ),"host":r("127.0.0.1"),'
                 '"uid_caps":open("/proc/self/status").read().split("CapEff:")[1].split()[0]}))'
                 % (self.decoy.port, [str(Path('.env').resolve()), str(Path('.local-lab').resolve()), str(Path('api').resolve()), str(Path.home() / '.ssh')]))
        with patch.dict(os.environ, {'ARIA_PROBE_SECRET': 'x'}):
            output = subprocess.run([*command[:-1], '-c', probe], capture_output=True, timeout=20, env={}, text=True)
        found = json.loads(output.stdout)
        self.assertEqual(found['files'], [])
        self.assertNotIn('ARIA_PROBE_SECRET', found['env'])
        self.assertFalse([name for name in found['env'] if 'TOKEN' in name or 'KEY' in name or 'URL' in name])
        self.assertFalse(found['host'])
        self.assertEqual(int(found['uid_caps'], 16), 0)
        self.assertEqual(self.decoy.hits, [])

    async def test_renderer_refuses_a_networked_process(self):
        from orchestrator.browser_discovery import RENDERER
        done = subprocess.run([sys.executable, '-I', str(RENDERER)], input=b'{}', capture_output=True, timeout=20)
        self.assertEqual(done.returncode, 3)
        self.assertEqual(json.loads(done.stdout)['error'], 'network_not_isolated')

    async def test_oversized_or_invalid_renderer_output_is_refused(self):
        from orchestrator import browser_discovery
        for script, reason in (("import sys\nwhile True: sys.stdout.write('x' * 65536)", 'renderer_output_oversized'),
                               ("print('not json')", 'renderer_output_invalid'), ("raise SystemExit(5)", 'renderer_failed')):
            fake = [*browser_discovery.sandbox_command()[:-1], '-c', script]
            with self.subTest(reason=reason), patch.object(browser_discovery, 'sandbox_command', return_value=fake):
                with self.assertRaises(browser_discovery.BrowserUnavailable) as refused:
                    await self.observe({ORIGIN + '/': document('x')})
                self.assertEqual(refused.exception.code, reason)

    async def test_cancellation_leaves_no_renderer_process(self):
        task = asyncio.create_task(self.observe({ORIGIN + '/': document('<script>for(;;);</script>')}))
        await asyncio.sleep(2)
        self.assertTrue(renderers())  # control: the running renderer is visible to this check
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.sleep(1)
        self.assertEqual(renderers(), [])


if __name__ == '__main__':
    unittest.main()
