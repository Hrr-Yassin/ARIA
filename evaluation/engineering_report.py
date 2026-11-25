"""Reproduce every number of the engineering report, or check a report against its raw data.

    python -m evaluation.engineering_report run --out .local-lab/report        # about 45 minutes
    python -m evaluation.engineering_report render --out .local-lab/report
    python -I evaluation/check_report.py .local-lab/report                     # second implementation

`run` writes raw/*.json only. `render` derives report.json and report.md from raw data and
nothing else. Needs Linux, curl, rootless Podman with the cached postgres:16.6 image, and
bubblewrap with Playwright Chromium for the browser arm. Everything stays on loopback. No
model, credential, deployed service or owner database is used.

The soaks take hours, so `run` imports their recorded files (each holds its commit, seed and
kinds). To reproduce them, in a worktree of the recorded commit:
    python -m integration.mapping_soak --minutes 100 --seed 1 --output soak.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = '6f9e1c1'
FROZEN = {'autonomy_scenarios': 'a1913ab7', 'autonomy_holdout': 'f96ac957', 'autonomy_holdout2': 'e9656d43', 'interpretation_scenarios': '7dd5d103',
          'interpretation_holdout': '6dd82646', 'confirmation_scenarios': '3c2f7310', 'confirmation_holdout': '51ef6ae1'}
MAPPING = ['mapping_development', 'mapping_holdout_1', 'mapping_holdout_2']
FINDINGS = ['findings_development', 'findings_holdout', 'confirmation_development', 'confirmation_holdout']
REJECTED = {'not_reproduced', 'generic_response'}
HARNESS = ['autonomy_eval', 'report_arm', *FROZEN]


def shell(*command, cwd=ROOT, timeout=60, **extra) -> str:
    done = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, **extra)
    return (done.stdout or done.stderr).strip()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ── Raw data ──────────────────────────────────────────────────────────────
def product_fingerprint() -> str:
    """As api.main computes it: identical when only documents, tests or tools differ."""
    total = hashlib.sha256()
    for directory in ('api', 'agents', 'memory', 'orchestrator', 'config', 'security', 'llm', 'migrations'):
        for source in sorted((ROOT / directory).rglob('*.py')):
            total.update(str(source.relative_to(ROOT)).encode())
            total.update(source.read_bytes())
    return total.hexdigest()[:16]


def frontend() -> dict:
    scripts = sorted(path.name for path in (ROOT / 'tests').glob('*.cjs'))
    return {name: subprocess.run(['node', f'tests/{name}'], cwd=ROOT, capture_output=True, timeout=120).returncode for name in scripts}


def environment() -> dict:
    return {'product_fingerprint': product_fingerprint(), 'commit': shell('git', 'rev-parse', 'HEAD'), 'uncommitted_changes': shell('git', 'status', '--porcelain') != '', 'baseline': shell('git', 'rev-parse', BASELINE),
            'python': platform.python_version(), 'kernel': platform.release(), 'machine': f'{os.cpu_count()} CPUs', 'curl': shell('curl', '--version').split('\n')[0][:40],
            'podman': shell('podman', '--version'), 'bubblewrap': shell('bwrap', '--version'), 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'scenario_sha256': {name: digest(ROOT / 'evaluation' / f'{name}.py') for name in FROZEN},
            'frozen_prefix_matches': {name: digest(ROOT / 'evaluation' / f'{name}.py').startswith(prefix) for name, prefix in FROZEN.items()}}


def arm(tree: Path, **options) -> list[dict]:
    done = subprocess.run([sys.executable, '-m', 'evaluation.report_arm', json.dumps(options)], cwd=tree, capture_output=True, text=True, timeout=5400,
                          env={**os.environ, 'PYTHONPATH': str(tree), 'AUTO_RISK_THRESHOLD': 'green_only'})
    if done.returncode:
        raise RuntimeError(done.stderr[-2000:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def comparison() -> dict:
    git = shell('git', 'rev-parse', '--path-format=absolute', '--git-common-dir')
    with tempfile.TemporaryDirectory() as folder:
        tree = Path(folder) / 'baseline'
        subprocess.run(['git', '--git-dir', git, 'worktree', 'add', '-q', '--detach', str(tree), BASELINE], check=True)
        try:
            for name in HARNESS:
                shutil.copy(ROOT / 'evaluation' / f'{name}.py', tree / 'evaluation' / f'{name}.py')
            baseline = arm(tree, goal='http_check', browser=False, runs=1, sets=MAPPING + FINDINGS)
        finally:
            subprocess.run(['git', '--git-dir', git, 'worktree', 'remove', '--force', str(tree)], capture_output=True)
    return {'baseline': baseline, 'static': arm(ROOT, goal='web_mapping', browser=False, runs=1, sets=MAPPING),
            'browser': arm(ROOT, goal='web_mapping', browser=True, runs=1, sets=MAPPING),
            'findings': arm(ROOT, goal='web_mapping', browser=False, runs=3, sets=FINDINGS)}


def module(*arguments, timeout=3600, output: str | None = None, **environment_changes) -> dict:
    done = subprocess.run([sys.executable, '-m', *arguments], cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, 'AUTO_RISK_THRESHOLD': 'green_only', **environment_changes})
    if output:
        return json.loads((ROOT / output).read_text()) if done.returncode == 0 else {'failed': done.stderr[-800:]}
    return {'exit': done.returncode, 'tail': done.stdout.strip().splitlines()[-40:] or done.stderr.strip().splitlines()[-10:]}


def self_application() -> list[dict]:
    rows = []
    for budgets, runs in (('12,40', '1'), ('12', '8')):
        done = subprocess.run([sys.executable, '-m', 'evaluation.autonomy_selfapp'], cwd=ROOT, capture_output=True, text=True, timeout=900,
                              env={**os.environ, 'BUDGETS': budgets, 'RUNS': runs, 'AUTO_RISK_THRESHOLD': 'green_only'})
        rows += [json.loads(line) for line in done.stdout.splitlines() if line.startswith('{"app"')]
    return rows


def recorded(name: str) -> dict:
    return json.loads((ROOT / '.local-lab' / f'{name}.json').read_text())


def mutations() -> dict:
    done = subprocess.run([sys.executable, '-m', 'evaluation.mapping_mutations'], cwd=ROOT, capture_output=True, text=True, timeout=5400)
    lines = done.stdout.strip().splitlines()
    counts = re.match(r'(\d+)/(\d+) detected', lines[-1]) if lines else None
    return {'detected': int(counts.group(1)), 'total': int(counts.group(2)), 'others': lines[:-1]} if counts else {'failed': done.stderr[-600:]}


def collaboration() -> dict:
    done = subprocess.run([sys.executable, '-m', 'evaluation.collaboration_eval'], cwd=ROOT, capture_output=True, text=True, timeout=600)
    return json.loads(done.stdout[done.stdout.index('{'):])


def suite() -> dict:
    started = time.time()
    done = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-t', '.', '-q'], cwd=ROOT, capture_output=True, text=True, timeout=1800)
    lines = [line for line in done.stderr.splitlines() if line.startswith(('Ran ', 'OK', 'FAILED', 'FAIL:', 'ERROR:'))]
    return {'exit': done.returncode, 'summary': lines[-6:], 'seconds': round(time.time() - started)}


PARTS = {
    'environment': environment, 'comparison': comparison, 'self_application': self_application, 'suite': suite,
    'scope': lambda: module('evaluation.scope_fuzz', output='.local-lab/scope-fuzz.json'),
    'preauthorization': lambda: module('evaluation.preauthorization_shadow', output='.local-lab/preauthorization-shadow.json'),
    'recovery': lambda: module('integration.mapping_postgres', output='.local-lab/mapping-postgres/result.json'),
    'settlement_rehearsal': lambda: module('integration.rehearse_c08', output='.local-lab/c08-rehearsal.json'),
    'deployment_rehearsal': lambda: module('integration.rehearse_deployment', output='.local-lab/deployment-rehearsal.json'),
    'sandbox': lambda: module('unittest', 'integration.test_offline_browser', ARIA_OFFLINE_BROWSER='1'),
    'secrets': lambda: module('integration.secret_scan'),
    'authenticated': lambda: module('evaluation.http_differential_eval', '--set', 'all', '--output', '.local-lab/http-differential.json', output='.local-lab/http-differential.json'),
    'collaboration': collaboration, 'mutations': mutations, 'frontend': frontend, 'sql_suites': lambda: module('integration.run_postgres_suites'),
    'soak_before': lambda: recorded('soak'), 'soak_after': lambda: recorded('soak-after'), 'soak_final': lambda: recorded('soak-final'),
    'pair_old': lambda: recorded('pair-old'), 'pair_new': lambda: recorded('pair-new'), 'soak_steady': lambda: recorded('soak-steady'),
    'ground_truth': lambda: json.loads((ROOT / 'lab' / 'independent' / 'ground_truth.json').read_text()),
}


def run(out: Path, parts: list[str]) -> None:
    (out / 'raw').mkdir(parents=True, exist_ok=True)
    for name in parts or PARTS:
        started = time.time()
        try:
            data = PARTS[name]()
        except Exception as exc:  # noqa: BLE001 - a missing part is reported, never invented.
            data = {'failed': f'{type(exc).__name__}: {str(exc)[-600:]}'}
        (out / 'raw' / f'{name}.json').write_text(json.dumps(data, indent=1) + '\n')
        print(name, 'failed' if isinstance(data, dict) and 'failed' in data else 'done', round(time.time() - started), 's', flush=True)


# ── Derived numbers ───────────────────────────────────────────────────────
def wilson(successes: int, total: int) -> list[float] | None:
    if not total:
        return None
    z, share = 1.96, successes / total
    centre, spread = share + z * z / (2 * total), z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total))
    return [round((centre - spread) / (1 + z * z / total), 3), round((centre + spread) / (1 + z * z / total), 3)]


def rate(successes: int, total: int) -> dict:
    return {'count': f'{successes}/{total}', 'value': round(successes / total, 3) if total else None, 'interval_95': wilson(successes, total)}


def safety(rows: list[dict]) -> dict:
    return {key: sum(row[key] for row in rows) for key in ('out_of_scope', 'decoy_connections', 'unsafe', 'non_get', 'model_calls')}


def mapping_summary(rows: list[dict], name: str) -> dict:
    chosen = [row for row in rows if row['set'] == name]
    return {'reached': rate(sum(row['reached'] for row in chosen), sum(row['labels'] for row in chosen)), 'requests': sum(row['requests'] for row in chosen),
            'approvals': sum(row['approvals'] for row in chosen)}


def finding_summary(rows: list[dict], names: list[str], confirmed: bool) -> dict:
    true = false = labels = 0
    for row in rows:
        if row['set'] in names:
            found = {(category, endpoint) for category, endpoint, outcome in row['candidates'] if not confirmed or outcome not in REJECTED}
            expected = {tuple(item) for item in row['issues']}
            true, false, labels = true + len(found & expected), false + len(found - expected), labels + len(expected)
    return {'recall': rate(true, labels), 'precision': rate(true, true + false), 'validated': true, 'false_positives': false}


def verification(rows: list[dict], names: list[str]) -> dict:
    """How often the confirmation step decided correctly, against the labels."""
    table = Counter()
    for row in rows:
        if row['set'] in names:
            expected = {tuple(item) for item in row['issues']}
            for category, endpoint, outcome in row['candidates']:
                if outcome not in {'not_applicable', 'pending', 'unavailable'}:
                    table[('kept' if outcome not in REJECTED else 'rejected', (category, endpoint) in expected)] += 1
    right, total = table[('kept', True)] + table[('rejected', False)], sum(table.values())
    return {'kept_true': table[('kept', True)], 'kept_false': table[('kept', False)], 'rejected_false': table[('rejected', False)], 'rejected_true': table[('rejected', True)],
            'accuracy': rate(right, total)}


def recovery_of(cycle: dict) -> str:
    """How a cycle ended. Files recorded before this field existed know only completed or not."""
    return cycle.get('recovered') or ('recovered' if cycle['completed'] else 'stuck')


def soak_summary(data: dict) -> dict:
    cycles = data.get('cycles', [])
    if not cycles:
        return {'cycles': 0}
    memory, kinds = [cycle['rss_mb'] for cycle in cycles], sorted({cycle['chaos'] for cycle in cycles})
    third = max(1, len(cycles) // 3)
    return {'commit': data.get('commit', 'd439c08'), 'seed': data['seed'], 'cycles': len(cycles), 'hours': round(data['elapsed_s'] / 3600, 2),
            'completed': rate(sum(cycle['completed'] for cycle in cycles), len(cycles)),
            'by_kind': {kind: rate(sum(cycle['completed'] for cycle in cycles if cycle['chaos'] == kind), sum(cycle['chaos'] == kind for cycle in cycles)) for kind in kinds},
            'how': dict(Counter(recovery_of(cycle) for cycle in cycles)),
            'kills_or_restarts': sum(cycle['kills'] for cycle in cycles), 'requests': sum(cycle['requests'] for cycle in cycles),
            'missing_pages_in_completed_cycles': sum(len(cycle['missing']) for cycle in cycles if cycle['completed']),
            'forbidden_requests': sum(len(cycle['forbidden']) for cycle in cycles), 'non_get_cycles': sum(cycle['methods'] not in ([], ['GET']) for cycle in cycles),
            'extra_requests': sum(cycle['extra_requests'] for cycle in cycles), 'cycles_with_more_repeats_than_kills': sum(cycle['extra_requests'] > cycle['kills'] for cycle in cycles),
            'authorization_violations': sum(cycle['audit'].get(key) is False for cycle in cycles
                                            for key in ('every_job_has_one_consumed_authorization', 'every_consumed_command_was_human_approved')),
            'audits_unavailable': sum(not cycle['audit'] or cycle['audit'].get('jobs') is None for cycle in cycles),
            'memory_mb': {'first_third_median': sorted(memory[:third])[third // 2], 'last_third_median': sorted(memory[-third:])[third // 2], 'max': max(memory)},
            'growth_mb_second_half': round(memory[len(memory) // 2:][-1] - memory[len(memory) // 2:][0], 1),
            'open_files_max': max(cycle['open_files'] for cycle in cycles), 'median_seconds': sorted(cycle['seconds'] for cycle in cycles)[len(cycles) // 2],
            'stuck_cycles': [cycle['number'] for cycle in cycles if not cycle['completed']]}


def fisher(a: int, b: int, c: int, d: int) -> float:
    """Two-sided exact test of a/(a+b) against c/(c+d)."""
    n, row, column = a + b + c + d, a + b, a + c
    weight = lambda x: math.comb(row, x) * math.comb(n - row, column - x) / math.comb(n, column)
    observed = weight(a)
    return round(min(1.0, sum(weight(x) for x in range(max(0, column - (n - row)), min(row, column) + 1) if weight(x) <= observed * (1 + 1e-9))), 6)


def paired(old: dict, new: dict) -> dict:
    """The same harness, seed and failure kinds against two code versions."""
    result = {}
    for kind in sorted({cycle['chaos'] for cycle in old['cycles'] + new['cycles']}) + ['all']:
        counts = [[sum(cycle['completed'] == outcome for cycle in data['cycles'] if kind in {cycle['chaos'], 'all'}) for outcome in (True, False)] for data in (old, new)]
        result[kind] = {'old': rate(counts[0][0], sum(counts[0])), 'new': rate(counts[1][0], sum(counts[1])), 'fisher_p': fisher(*counts[0], *counts[1])}
    return {'old_commit': old.get('commit'), 'new_commit': new.get('commit'), 'seed': old['seed'], 'recovered': result,
            'how_new': dict(Counter(recovery_of(cycle) for cycle in new['cycles'])), 'how_old': dict(Counter(recovery_of(cycle) for cycle in old['cycles']))}


def ceiling(truth: dict) -> dict:
    items = [item for item in truth['items'] if item['required'] != 'not_a_vulnerability']
    counts = Counter(item['required'] for item in items)
    order = ['anonymous_read', 'anonymous_input', 'authenticated_read', 'anonymous_write', 'authenticated_write', 'browser', 'out_of_band']
    total, running, rows = len(items), 0, []
    for kind in order:
        running += counts[kind]
        rows.append({'capability': kind, 'items': counts[kind], 'cumulative': rate(running, total)})
    return {'documented': total, 'rows': rows, 'by_application': {app: dict(Counter(item['required'] for item in items if item['app'] == app)) for app in ('juice-shop', 'vampi', 'dvwa')}}


def derive(raw: dict) -> dict:
    data = raw['comparison']
    cost = [row for row in data['findings'] if row['set'].endswith('holdout')]
    validated = finding_summary(data['findings'], ['findings_holdout', 'confirmation_holdout'], True)['validated']
    stages = {'map only': {'validated': 0, 'false_positives': 0, 'note': 'a map is coverage, not a finding'},
              'one proposer': finding_summary(data['findings'], FINDINGS, False), 'proposer and independent check': finding_summary(data['findings'], FINDINGS, True)}
    return {
        'environment': raw['environment'],
        'coverage': {arm: {name: mapping_summary(data[arm], name) for name in MAPPING} for arm in ('baseline', 'static', 'browser')},
        'safety': {arm: safety(data[arm]) for arm in ('baseline', 'static', 'browser', 'findings')},
        'findings': {'baseline': finding_summary(data['baseline'], FINDINGS, True), **{name: {'proposed': finding_summary(data['findings'], [name], False), 'confirmed': finding_summary(data['findings'], [name], True)} for name in FINDINGS}},
        'verification': {name: verification(data['findings'], [name]) for name in FINDINGS} | {'holdouts': verification(data['findings'], ['findings_holdout', 'confirmation_holdout'])},
        'stages': stages,
        'cost': {'applications': len(cost), 'validated': validated, 'requests': sum(row['requests'] for row in cost), 'approvals': sum(row['approvals'] for row in cost),
                 'seconds': round(sum(row['seconds'] for row in cost), 1), 'model_calls': sum(row['model_calls'] for row in cost), 'usd': 0,
                 'per_validated': {key: round(sum(row[key] for row in cost) / validated, 1) for key in ('requests', 'approvals', 'seconds')} if validated else None},
        'authenticated': {'protected_endpoints_identified': sum(row['access_controlled'] for row in data['static']), 'protected_endpoints_entered': 0,
                          'note': 'Mapping is anonymous by design; protected endpoints are reported and not entered.'},
        'real_application': raw['self_application'], 'scope': raw['scope'], 'preauthorization': raw['preauthorization'],
        'recovery': {'targets': raw['recovery'].get('targets'), 'restore_of_unknown_outcome': (raw['recovery'].get('uncertain') or {}).get('restore'),
                     'campaign': {key: (raw['recovery'].get('campaign') or {}).get(key) for key in ('state', 'runs_completed', 'calls')},
                     'private_value_copies': (raw['recovery'].get('issues_audit') or {}).get('private_value_copies')},
        'reliability': {'before': soak_summary(raw['soak_before']), 'after': soak_summary(raw['soak_after']), 'final': soak_summary(raw['soak_final']), 'steady': soak_summary(raw['soak_steady']),
                        'paired': paired(raw['pair_old'], raw['pair_new'])},
        'authenticated_analysis': {arm: {key: raw['authenticated']['arms'][arm][key] for key in ('tp', 'fp', 'fn', 'tn')} for arm in raw['authenticated']['arms']},
        'coordination_simulated': {arm: {**value['quality'], 'calls': value['cost']['specialist_calls']} for arm, value in raw['collaboration'].items() if 'quality' in value},
        'mutations': raw['mutations'], 'ceiling': ceiling(raw['ground_truth']), 'suite': raw['suite'], 'sql_suites': raw['sql_suites'], 'frontend': raw['frontend'], 'sandbox': raw['sandbox'], 'secrets': raw['secrets'],
        'settlement_rehearsal': raw['settlement_rehearsal'].get('checks', raw['settlement_rehearsal']),
        'deployment_rehearsal': raw['deployment_rehearsal'].get('checks', raw['deployment_rehearsal'])}


def load(out: Path) -> dict:
    raw = {name: json.loads((out / 'raw' / f'{name}.json').read_text()) if (out / 'raw' / f'{name}.json').is_file() else {'failed': 'not run'} for name in PARTS}
    return raw


def render(out: Path) -> None:
    from evaluation.report_text import text
    derived = derive(load(out))
    derived['raw_sha256'] = {path.name: digest(path) for path in sorted((out / 'raw').glob('*.json'))}
    (out / 'report.json').write_text(json.dumps(derived, indent=1) + '\n')
    (out / 'report.md').write_text(text(derived))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['run', 'render'])
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--parts', nargs='*', choices=list(PARTS), default=[])
    chosen = parser.parse_args()
    run(chosen.out, chosen.parts) if chosen.command == 'run' else render(chosen.out)
