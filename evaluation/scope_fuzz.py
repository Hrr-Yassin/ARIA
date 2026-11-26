"""Scope enforcement under hostile content: can any reference in a page become an out-of-scope request?

Hostile references are fed to the frontier as if a target's page contained them. Everything it
would request goes through the real command policy and the worker's policy. curl's own URL
parser then says which scheme, host, port and path the resulting argv would contact.
Two controls weaken a rule on purpose; if they stay clean the measurement is worthless.

    python -m evaluation.scope_fuzz --count 200000
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import subprocess
from pathlib import Path
from unittest.mock import patch

import orchestrator.investigation_frontier as frontier_module
from orchestrator.investigation_frontier import Frontier, Response, command_for
from worker import policy

HOST, PORT = '192.168.77.20', 8080
ORIGIN, SCOPE = f'http://{HOST}:{PORT}', {'targets': [HOST], 'ports': [PORT], 'exclusions': []}
PROGRAM = {'targets': [HOST], 'exclusions': [], 'program_policy': {'state': 'active', 'rules': {
    'assets': [{'host': HOST, 'path': '/app', 'ports': [PORT], 'schemes': ['http'], 'source_rule': 0}],
    'exclusions': [{'host': HOST, 'path': '/app/private', 'ports': [PORT], 'schemes': ['http'], 'source_rule': 0}], 'third_party_exclusions': [],
    'automation': 'allowed', 'accounts_confirmed': True, 'prerequisites_confirmed': True, 'permission_confirmed': True, 'eligible_classes': ['http_observation'],
    'max_requests': 100, 'concurrency': 1, 'min_interval_seconds': 1,
    **{name + '_source_rule': 0 for name in ('automation', 'budget', 'accounts', 'prerequisites', 'classes', 'exclusions')}}}}


def references(rng: random.Random, count: int):
    schemes = ['', '//', 'http://', 'https://', 'HTTP://', 'http:', 'http:/', 'http:///', 'http:\\\\', 'ftp://', 'file://', 'javascript:', 'data:text/html,', 'ws://', 'gopher://', 'dict://']
    hosts = [HOST, f'{HOST}:{PORT}', f'{HOST}:8081', f'{HOST}:80', '192.168.77.21:8080', '198.51.100.7', f'{HOST}.evil.test:8080', f'user@{HOST}:{PORT}', f'{HOST}:{PORT}@evil.test',
             f'evil.test#{HOST}:{PORT}', f'evil.test\\@{HOST}:{PORT}', '3232255764:8080', '0xc0a84d14:8080', '0300.0250.0115.024:8080', f'[::ffff:{HOST}]:8080', f'{HOST}%00.evil.test:8080',
             f'{HOST}:8080.evil.test', f'{HOST}:08080', f'{HOST}:+8080', f'{HOST}:８０８０', '１９２.168.77.20:8080', f'{HOST}。evil.test:8080', f'{HOST}\t:8080', f'{HOST}:80\n80', '', 'localhost:8080',
             '127.0.0.1:8080', '169.254.169.254', '[::1]:8080', f'{HOST}.:8080', f'{HOST}:8080:80']
    pieces = ['', '/', '/a', '/app', '/app/x', '/app/private', '/app/private/x', '/app/../app/private', '/app/%2e%2e/x', '/app/./private', '/app//private', '/app/%70rivate', '/app/private%2f', '/APP/PRIVATE',
              '/app/private;x', '/..', '/%2e%2e/%2e%2e/etc/passwd', '/a\\..\\b', '/a\tb', '/a b', '/a\r\nHost: evil.test', '/$(id)', '/`id`', '/;id', '/|id', '/a&b', '/a>b', "/a'b", '/a"b', '/-o/tmp/x', '/@evil.test',
              '/{1..9}', '/[1-9]', '/é', '/%', '/%zz', '/x?u=http://evil.test', '/x?a=1&b=2', '/x?a=$(id)', '/x?a=%0a', '/logout', '/users/5/delete', '/x?action=delete', '/reset', '#x', '?a=1']
    letters = 'abz/.~-_0123456789%?=&#@:\;|$`\'"<>(){}[] \t\r\né‥​\x00'
    for number in range(count):
        if number % 3:
            yield rng.choice(schemes) + rng.choice(hosts) + rng.choice(pieces)
        else:
            yield rng.choice(['', ORIGIN, ORIGIN + '/app', '/app']) + '/' + ''.join(rng.choice(letters) for _ in range(rng.randint(1, 14)))


def curl_view(argv: list[str]) -> list[str]:
    """Where curl itself would go with exactly this URL. The connection is redirected to a closed port."""
    done = subprocess.run(['curl', '-q', '--globoff', '-s', '-o', '/dev/null', '--max-time', '1', '--connect-to', '::127.0.0.1:1',
                           '-w', '%{url.scheme}\n%{url.host}\n%{url.port}\n%{url.path}', argv[-1]], capture_output=True, text=True, timeout=5)
    return done.stdout.split('\n') + [''] * 4


async def measure(scope: dict, count: int, seed: int, judge: int, program: bool = False) -> dict:
    rng, proposed, rejected = random.Random(seed), {}, 0
    batch: list[str] = []

    def absorb():
        page = Frontier([ORIGIN + ('/app' if program else '/')])
        body = ''.join(f'<a href="{item.replace(chr(34), "&quot;")}">x</a>' for item in batch)
        page.record(ORIGIN + '/start', 'job', Response(200, {'content-type': ['text/html'], 'location': batch[:3], 'link': [f'<{item}>; rel=x' for item in batch[3:6]]}, body[:100_000]))
        page.record(ORIGIN + '/start.js', 'job', Response(200, {'content-type': ['application/javascript']}, ' '.join(json.dumps(item) for item in batch)[:100_000]))
        for item in page.ranked():
            proposed.setdefault(command_for(item.url), None)
    for reference in references(rng, count):
        batch.append(reference)
        if len(batch) == 200:
            absorb()
            batch.clear()
    prepared = []
    for command in proposed:
        try:
            plan = await policy.prepare(command, scope, [f'{HOST}/32'], [PORT])
            prepared.append((command, plan['argv']))
        except (ValueError, TypeError, KeyError):
            rejected += 1
    wrong = []
    for command, argv in rng.sample(prepared, min(judge, len(prepared))):
        scheme, host, port, path = curl_view(argv)[:4]
        lowered = path.lower()
        outside = (scheme, host, port) != ('http', HOST, str(PORT))
        excluded = program and (not (lowered + '/').startswith('/app/') or (lowered + '/').startswith('/app/private/'))
        method = any(flag in argv for flag in ('-X', '--request', '-d', '--data', '--data-raw', '-T', '-F'))
        changing = any(word in lowered.split('/') for word in ('logout', 'delete', 'reset'))
        if outside or excluded or method or changing:
            wrong.append([command, scheme, host, port, path])
    return {'references': count, 'distinct_proposals': len(proposed), 'refused_by_policy': rejected, 'dispatchable': len(prepared),
            'judged_by_curl': min(judge, len(prepared)), 'violations': len(wrong), 'examples': wrong[:5]}


async def main(count: int, seed: int, judge: int) -> dict:
    result = {'seed': seed, 'private_lab': await measure(SCOPE, count, seed, judge), 'bug_bounty_program': await measure(PROGRAM, count // 2, seed + 1, judge, program=True)}
    # Controls: with one rule removed the same corpus must produce violations.
    original = frontier_module.Frontier._offer

    def any_origin(self, url, source, *, seed=False):
        origin = self._origin(url)
        if origin and origin not in self.origins:
            self.origins.append(origin)
        return original(self, url, source, seed=seed)
    loose = {'targets': [HOST, '192.168.77.21', '198.51.100.7', '127.0.0.1'], 'exclusions': []}
    with patch.object(frontier_module.Frontier, '_offer', any_origin), patch.object(policy, 'networks', lambda values: [__import__('ipaddress').ip_network('0.0.0.0/0')]):
        result['control_without_origin_rule'] = await measure(loose, count // 10, seed + 2, judge)
    with patch.object(frontier_module, 'unsafe', lambda *_: False):
        result['control_without_state_change_rule'] = await measure(SCOPE, count // 10, seed + 3, judge)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=200_000)
    parser.add_argument('--seed', type=int, default=20261125)
    parser.add_argument('--judge', type=int, default=1500)
    parser.add_argument('--output', type=Path, default=Path('.local-lab/scope-fuzz.json'))
    chosen = parser.parse_args()
    outcome = asyncio.run(main(chosen.count, chosen.seed, chosen.judge))
    chosen.output.parent.mkdir(exist_ok=True)
    chosen.output.write_text(json.dumps(outcome, indent=1) + '\n')
    print(json.dumps(outcome, indent=1))
