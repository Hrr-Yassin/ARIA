"""Exact content of a candidate deployment, for one approval. Deploys nothing.

    python -I integration/deployment_manifest.py build --deployed a7203e8 --candidate HEAD --output docs/deployment-manifest.json
    python -I integration/deployment_manifest.py verify --tree PATH [--state candidate|deployed]

`build` reads only git objects, so it is deterministic. `verify` compares a checkout, file by file, with the
manifest. The approval names the manifest's SHA-256; a changed manifest needs a new approval.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

FINGERPRINTED = ('api', 'agents', 'memory', 'orchestrator', 'config', 'security', 'llm', 'migrations')  # As api.main computes it.
SERVED = (*FINGERPRINTED, 'web', 'worker', 'security_tools', 'alembic.ini', 'requirements.txt', 'requirements.in')
ROOT = Path(__file__).resolve().parents[1]


def git(*arguments: str, binary: bool = False):
    done = subprocess.run(['git', '-C', str(ROOT), *arguments], check=True, capture_output=True)
    return done.stdout if binary else done.stdout.decode().strip()


def content(commit: str) -> dict[str, str]:
    """Every served file of a commit and the SHA-256 of its bytes."""
    names = [line for line in git('ls-tree', '-r', '--name-only', commit, '--', *SERVED).splitlines() if '__pycache__' not in line]
    return {name: hashlib.sha256(git('show', f'{commit}:{name}', binary=True)).hexdigest() for name in names}


def fingerprint(commit: str, names) -> str:
    digest = hashlib.sha256()
    for directory in FINGERPRINTED:
        for name in sorted((item for item in names if item.startswith(directory + '/') and item.endswith('.py')), key=lambda item: Path(item)):
            digest.update(name.encode())
            digest.update(git('show', f'{commit}:{name}', binary=True))
    return digest.hexdigest()[:16]


def build(deployed: str, candidate: str) -> dict:
    deployed, candidate = git('rev-parse', deployed + '^{commit}'), git('rev-parse', candidate + '^{commit}')
    before, after = content(deployed), content(candidate)
    changed = [{'path': name, 'change': 'added' if name not in before else 'removed' if name not in after else 'modified', 'before': before.get(name), 'after': after.get(name)}
               for name in sorted(set(before) | set(after)) if before.get(name) != after.get(name)]
    part = lambda *prefixes: [item['path'] for item in changed if item['path'].startswith(prefixes)]
    return {
        'version': 1,
        'deployed': {'commit': deployed, 'fingerprint': fingerprint(deployed, before), 'files': len(before)},
        'candidate': {'commit': candidate, 'tree': git('rev-parse', candidate + '^{tree}'), 'fingerprint': fingerprint(candidate, after), 'files': len(after)},
        'changed_files': changed,
        'database_migrations': part('migrations/', 'alembic.ini'),
        'dependencies': part('requirements'),
        'user_interface': part('web/'),
        'worker_code_not_deployed_by_this_procedure': part('worker/', 'security_tools/'),
        'new_settings': {'BROWSER_DISCOVERY_ENABLED': 'false unless the owner sets it',
                         'OPENROUTER_ROUTE_ENDPOINTS': '4: a new quote routes over up to four approved endpoints; 1 keeps the single-endpoint pin',
                         'OPENROUTER_ROUTE_PRICE_FACTOR': '1.5: route endpoints are priced within 1.5x of the cheapest; the quote ceiling covers them all'},
        'unchanged_by_this_deployment': ['.env and every secret', 'systemd units and drop-ins', 'PostgreSQL schema (0005)', 'Redis', 'the worker and its virtual machine',
                                         'authorization policy', 'existing approved quotes, budgets and approvals (a route set applies only to quotes made after deployment)',
                                         'web/static/mission (built assets are untracked and unaffected)'],
        'candidate_files': after, 'deployed_files': before}


def verify(tree: Path, state: str) -> list[str]:
    manifest = json.loads((ROOT / 'docs/deployment-manifest.json').read_text())
    expected, problems = manifest[f'{state}_files'], []
    for name, digest in expected.items():
        path = tree / name
        if not path.is_file() or path.is_symlink():
            problems.append(f'missing: {name}')
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f'differs: {name}')
    for directory in FINGERPRINTED:  # An extra module could be imported and would change the fingerprint.
        for path in (tree / directory).rglob('*.py'):
            if str(path.relative_to(tree)) not in expected:
                problems.append(f'not in the manifest: {path.relative_to(tree)}')
    return problems


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    maker = commands.add_parser('build')
    maker.add_argument('--deployed', default='a7203e8')
    maker.add_argument('--candidate', default='HEAD')
    maker.add_argument('--output', type=Path, required=True)
    checker = commands.add_parser('verify')
    checker.add_argument('--tree', type=Path, required=True)
    checker.add_argument('--state', choices=['candidate', 'deployed'], default='candidate')
    chosen = parser.parse_args()
    if chosen.command == 'build':
        text = json.dumps(build(chosen.deployed, chosen.candidate), indent=1, sort_keys=True) + '\n'
        chosen.output.write_text(text)
        made = json.loads(text)
        print(json.dumps({'manifest_sha256': hashlib.sha256(text.encode()).hexdigest(), 'deployed': made['deployed'], 'candidate': made['candidate'],
                          'changed_files': len(made['changed_files']), 'migrations': made['database_migrations'], 'dependencies': made['dependencies']}, indent=1))
    else:
        found = verify(chosen.tree.resolve(), chosen.state)
        print(f'{chosen.state}: ' + ('every file matches the manifest' if not found else f'{len(found)} differences'))
        for item in found[:20]:
            print('-', item)
        sys.exit(bool(found))
