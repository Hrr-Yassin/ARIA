"""Manage the isolated evaluation laboratory. Installation is bound to an approved manifest.

    python lab/independent/lab.py plan                 # every command, nothing executed
    python lab/independent/lab.py check                # read-only host prerequisites
    python lab/independent/lab.py install --approve H  # H must be the manifest's SHA-256; pulls by digest and verifies
    python lab/independent/lab.py remove  --approve H

Containers have no network: only a private loopback, no route, no published port. Programs
reach an application by entering its network namespace.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

MANIFEST = Path(__file__).with_name('manifest.json')


def manifest() -> dict:
    return json.loads(MANIFEST.read_text())


def manifest_digest() -> str:
    return hashlib.sha256(MANIFEST.read_bytes()).hexdigest()


def reference(image: dict) -> str:
    """Repository pinned to the platform manifest, so the tag no longer matters."""
    return image['reference'].rsplit(':', 1)[0] + '@' + image['platform_digest']


def run_command(name: str, spec: dict, image: dict, label: str, share: str | None = None) -> list[str]:
    command = ['podman', 'run', '--detach', '--rm', '--pull=never', '--name', label, '--network', f'container:{share}' if share else 'none',
               '--memory', f'{spec["memory_mb"]}m', '--memory-swap', f'{spec["memory_swap_mb"]}m', '--cpus', str(spec['cpus']),
               '--pids-limit', str(spec['pids']), '--cap-drop=ALL', '--security-opt=no-new-privileges', '--restart=no', '--log-driver=k8s-file',
               '--label', 'aria.independent-lab=1']
    command += [f'--cap-add={capability}' for capability in spec['cap_add']]
    for key, value in spec['environment'].items():
        command += ['--env', f'{key}={value}']
    return [*command, reference(image)]


def podman(*arguments: str, check: bool = True) -> str:
    done = subprocess.run(['podman', *arguments], capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(f'podman {arguments[0]} failed: {done.stderr.strip()[-300:]}')
    return done.stdout.strip()


DVWA_SETUP = '''
import http.cookiejar, re, sys, time, urllib.parse, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
for attempt in range(20):
    page = opener.open(sys.argv[1] + '/setup.php', timeout=20).read().decode('utf-8', 'replace')
    token = re.search(r"name=.user_token. value=.([0-9a-f]{32}).", page)
    form = {'create_db': 'Create / Reset Database', **({'user_token': token.group(1)} if token else {})}
    answer = opener.open(sys.argv[1] + '/setup.php', urllib.parse.urlencode(form).encode(), timeout=60).read().decode('utf-8', 'replace')
    login = opener.open(sys.argv[1] + '/login.php', timeout=20)
    if login.geturl().endswith('/login.php') and 'name="username"' in login.read().decode('utf-8', 'replace'):
        sys.exit(0)
    time.sleep(3)
sys.exit('the login page never became available')
'''


class Application:
    """One running application and the way into its network namespace."""

    def __init__(self, name: str):
        self.document = manifest()
        self.name, self.spec, self.token = name, self.document['containers'][name], uuid.uuid4().hex[:8]
        self.labels: list[str] = []
        self.origin = f'http://127.0.0.1:{self.spec["port"]}' if self.spec['port'] != 80 else 'http://127.0.0.1'

    def __enter__(self):
        try:
            companion = self.spec.get('companion')
            first = companion or self.name
            self._start(first)
            if companion:
                self._start(self.name, share=self.labels[0])
            pid = podman('inspect', '--format', '{{.State.Pid}}', self.labels[0])
            self.enter = ['podman', 'unshare', 'nsenter', '--net', f'--target={pid}', '--']
            self.verify_isolation()
            self._wait()
            self._setup()
            return self
        except BaseException:
            self.__exit__()
            raise

    def _start(self, name, share=None):
        spec, label = self.document['containers'][name], f'aria-lab-{name}-{self.token}'
        image = self.document['images'][spec['image']]
        subprocess.run(run_command(name, spec, image, label, share), check=True, capture_output=True, text=True)
        self.labels.append(label)
        assert podman('inspect', '--format', '{{.ImageDigest}}', label) in {image['platform_digest'], image['index_digest']}, 'unexpected image digest'

    def inside(self, *command: str, timeout: float = 30) -> subprocess.CompletedProcess:
        return subprocess.run([*self.enter, *command], capture_output=True, text=True, timeout=timeout)

    def verify_isolation(self) -> dict:
        interfaces = self.inside('ip', '-o', 'link').stdout.split('\n')
        names = sorted(line.split(': ')[1] for line in interfaces if ': ' in line)
        routes = self.inside('ip', 'route').stdout.strip()
        ports = ''.join(podman('port', label, check=False) for label in self.labels)
        # Neither check sends a packet, even if isolation were broken: a route lookup, and a
        # documentation address (RFC 5737) that must fail at once for lack of a route, not time out.
        lookup = self.inside('ip', 'route', 'get', '192.0.2.1').returncode
        egress = self.inside('curl', '-s', '-o', '/dev/null', '-m', '3', 'http://192.0.2.1/').returncode
        state = {'interfaces': names, 'routes': routes, 'published_ports': ports, 'route_lookup_exit': lookup, 'egress_curl_exit': egress}
        if names != ['lo'] or routes or ports or lookup == 0 or egress != 7:
            raise RuntimeError(f'isolation is not as approved: {state}')
        self.isolation = state
        return state

    def _wait(self, seconds: float = 120):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.inside('curl', '-s', '-o', '/dev/null', '-m', '3', self.origin + '/').returncode == 0:
                return
            time.sleep(1)
        raise RuntimeError(f'{self.name} did not become ready')

    def _setup(self) -> None:
        """What an owner does once after installing: create the application's own database. Not part of any measurement."""
        if self.name.startswith('vampi'):
            answer = self.inside('curl', '-s', '-m', '30', '-o', '/dev/null', '-w', '%{http_code}', self.origin + '/createdb', timeout=40).stdout.strip()
            if answer != '200':
                raise RuntimeError(f'VAmPI did not create its database: HTTP {answer}')
        if self.name == 'dvwa':
            done = self.inside('/usr/bin/python3', '-I', '-c', DVWA_SETUP, self.origin, timeout=120)
            if done.returncode:
                raise RuntimeError('DVWA did not create its database: ' + done.stderr[-200:])

    def usage(self) -> dict:
        raw = podman('stats', '--no-stream', '--format', '{{.Name}} {{.MemUsage}} {{.PIDs}}', *self.labels, check=False)
        return {'stats': raw.splitlines()}

    def __exit__(self, *_):
        for label in reversed(self.labels):
            podman('rm', '-f', '-t', '2', label, check=False)


def plan() -> None:
    document = manifest()
    print('manifest sha256', manifest_digest())
    for key, image in document['images'].items():
        print('podman pull', reference(image), f'   # {image["compressed_mb"]} MB, {image["reference"]}')
    for name, spec in document['containers'].items():
        owner = next((other for other, item in document['containers'].items() if item.get('companion') == name), None)
        share = None if not spec.get('companion') else f'aria-lab-{spec["companion"]}-TOKEN'
        print(' '.join(run_command(name, spec, document['images'][spec['image']], f'aria-lab-{name}-TOKEN', share)), f'  # with {owner}' if owner else '')


def check() -> int:
    free = shutil.disk_usage(Path.home()).free / 1e6
    memory = int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable'))) / 1024
    need = manifest()['requirements']
    facts = {'podman': bool(shutil.which('podman')), 'curl': bool(shutil.which('curl')), 'nsenter': bool(shutil.which('nsenter')),
             'rootless': podman('info', '--format', '{{.Host.Security.Rootless}}', check=False) == 'true',
             'disk': free > need['disk_mb_estimate'] * 1.5, 'memory': memory > need['peak_memory_mb'] * 1.5}
    print(json.dumps({**facts, 'disk_free_mb': round(free), 'memory_available_mb': round(memory)}, indent=1))
    return not all(facts.values())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['plan', 'check', 'install', 'remove'])
    parser.add_argument('--approve', help='SHA-256 of the manifest the owner approved')
    arguments = parser.parse_args()
    if arguments.command == 'plan':
        plan()
        return 0
    if arguments.command == 'check':
        return check()
    if arguments.approve != manifest_digest():
        print('refused: the approval does not name this exact manifest')
        return 1
    for image in manifest()['images'].values():
        if arguments.command == 'remove':
            podman('rmi', reference(image), check=False)
            continue
        podman('pull', '--quiet', reference(image))
        found = podman('image', 'inspect', '--format', '{{.Digest}}', reference(image))
        if found not in {image['platform_digest'], image['index_digest']}:
            print('refused: the pulled image has another digest', image['reference'])
            return 1
        print('installed', reference(image))
    return 0


if __name__ == '__main__':
    sys.exit(main())
