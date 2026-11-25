"""Launch the offline renderer and validate what it reports.

The renderer executes untrusted page code, so it never shares a process, environment,
filesystem or network with the API. If the sandbox cannot be built the feature is
unavailable; there is no less isolated fallback.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import resource
import shutil
import sys
from pathlib import Path

RENDERER = Path(__file__).resolve().parents[1] / 'worker' / 'offline_browser.py'
TIMEOUT = 50.0
MAX_OUTPUT = 2_000_000
METHODS = frozenset({'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'WEBSOCKET'})
TRIGGERS = frozenset({'load', 'click', 'submit'})
NAME = re.compile(r'[A-Za-z0-9_.\[\]-]{1,64}')


class BrowserUnavailable(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def browsers_path() -> Path:
    return Path(os.environ.get('PLAYWRIGHT_BROWSERS_PATH') or Path.home() / '.cache' / 'ms-playwright')


def sandbox_command() -> list[str]:
    bwrap = shutil.which('bwrap')
    if sys.platform != 'linux' or not bwrap:
        raise BrowserUnavailable('sandbox_unavailable')
    if importlib.util.find_spec('playwright') is None or not browsers_path().is_dir():
        raise BrowserUnavailable('browser_runtime_unavailable')
    prefix = Path(sys.prefix)
    return [bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
            '--setenv', 'PATH', '/usr/bin', '--setenv', 'HOME', '/tmp', '--setenv', 'LANG', 'C.UTF-8',
            '--setenv', 'PLAYWRIGHT_BROWSERS_PATH', '/browsers',
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib64', '/lib64', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/bin', '/bin', '--ro-bind-try', '/etc/fonts', '/etc/fonts',
            '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache', '--proc', '/proc', '--dev', '/dev',
            '--tmpfs', '/tmp', '--ro-bind', str(prefix), str(prefix), '--ro-bind', str(browsers_path()), '/browsers',
            '--ro-bind', str(RENDERER), '/renderer.py', '--', str(prefix / 'bin' / 'python'), '-I', '/renderer.py']


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))


def validate(raw: object, pages: list[str]) -> dict:
    """Renderer output is untrusted: keep only well-formed, bounded entries."""
    if not isinstance(raw, dict) or not isinstance(raw.get('attempts'), list) or not isinstance(raw.get('pages'), list):
        raise BrowserUnavailable('renderer_output_invalid')
    attempts = []
    for item in raw['attempts'][:400]:
        if not isinstance(item, dict):
            continue
        method, url, fields = item.get('method'), item.get('url'), item.get('fields')
        if (method not in METHODS or not isinstance(url, str) or not 0 < len(url) <= 2000
                or item.get('trigger') not in TRIGGERS or item.get('page') not in pages
                or not isinstance(fields, list) or not isinstance(item.get('kind'), str)):
            continue
        attempts.append({'method': method, 'url': url, 'kind': item['kind'][:20], 'trigger': item['trigger'],
                         'page': item['page'], 'answered': item.get('answered') is True,
                         'fields': [name for name in fields[:30] if isinstance(name, str) and NAME.fullmatch(name)]})
    outcomes = {entry.get('url'): str(entry.get('outcome'))[:60] for entry in raw['pages'] if isinstance(entry, dict)}
    return {'engine': str(raw.get('engine', ''))[:60], 'attempts': attempts,
            'pages': {page: outcomes.get(page, 'missing') for page in pages}}


async def _exchange(process: asyncio.subprocess.Process, payload: bytes) -> bytes:
    """Send the pages and read a bounded answer; a misbehaving renderer cannot exhaust this process."""
    assert process.stdin is not None and process.stdout is not None
    stdin, stdout = process.stdin, process.stdout

    async def send() -> None:
        try:
            stdin.write(payload)
            await stdin.drain()
            stdin.close()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the renderer refused its input; its exit code says why

    async def receive() -> bytes:
        output = bytearray()
        while chunk := await stdout.read(65536):
            output += chunk
            if len(output) > MAX_OUTPUT:
                raise BrowserUnavailable('renderer_output_oversized')
        return bytes(output)
    _, output = await asyncio.gather(send(), receive())
    await process.wait()
    return output


async def observe(pages: list[str], responses: dict[str, dict]) -> dict:
    """Render up to four captured pages offline. Sends nothing to any target."""
    command = sandbox_command()
    payload = json.dumps({'pages': pages[:4], 'responses': responses}).encode()
    process = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        env={}, preexec_fn=_limits)
    try:
        output = await asyncio.wait_for(_exchange(process, payload), TIMEOUT)
    except asyncio.TimeoutError:
        raise BrowserUnavailable('renderer_timeout') from None
    finally:
        if process.returncode is None:  # timeout or cancellation: bwrap takes the PID namespace with it
            process.kill()
            await process.wait()
    if process.returncode == 3:
        raise BrowserUnavailable('network_not_isolated')
    if process.returncode != 0:
        raise BrowserUnavailable('renderer_failed')
    try:
        return validate(json.loads(output), pages[:4])
    except ValueError:
        raise BrowserUnavailable('renderer_output_invalid') from None
