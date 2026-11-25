"""Recompute an engineering report from its raw data with a second implementation.

    python -I evaluation/check_report.py .local-lab/report

Imports nothing from this repository. Checks that the raw files are the ones the report names, that the
scenario files are the frozen ones, that every headline number follows from the raw data, and that the
rendered text contains those numbers. Exit status 1 and a list of differences otherwise.
"""
import hashlib
import json
import sys
from decimal import Decimal, getcontext
from fractions import Fraction
from math import factorial
from pathlib import Path

getcontext().prec = 40
FROZEN = {'autonomy_scenarios': 'a1913ab7', 'autonomy_holdout': 'f96ac957', 'autonomy_holdout2': 'e9656d43', 'interpretation_scenarios': '7dd5d103',
          'interpretation_holdout': '6dd82646', 'confirmation_scenarios': '3c2f7310', 'confirmation_holdout': '51ef6ae1'}
problems: list[str] = []
checked = 0


def expect(name, actual, expected):
    global checked
    checked += 1
    if actual != expected:
        problems.append(f'{name}: report says {actual!r}, raw data gives {expected!r}')


def interval(hits, total):
    if not total:
        return None
    z, p, n = Decimal('1.96'), Decimal(hits) / total, Decimal(total)
    middle, width = p + z * z / (2 * n), z * ((p * (1 - p) + z * z / (4 * n)) / n).sqrt()
    return [float(round((middle + sign * width) / (1 + z * z / n), 3)) for sign in (-1, 1)]


def same_rate(name, item, hits, total):
    expect(name, item['count'], f'{hits}/{total}')
    expect(name + ' value', item['value'], float(round(Decimal(hits) / total, 3)) if total else None)
    low_high = interval(hits, total)
    close = item['interval_95'] == low_high or (low_high and item['interval_95'] and all(abs(a - b) <= 0.0011 for a, b in zip(item['interval_95'], low_high)))
    expect(name + ' interval', True if close else item['interval_95'], True if close else low_high)


def hypergeometric(a, b, c, d):
    def choose(n, k):
        return Fraction(factorial(n), factorial(k) * factorial(n - k)) if 0 <= k <= n else Fraction(0)
    n, left, hits = a + b + c + d, a + b, a + c
    chance = {x: choose(left, x) * choose(n - left, hits - x) / choose(n, hits) for x in range(0, hits + 1)}
    return float(sum(value for value in chance.values() if value <= chance[a] * (1 + Fraction(1, 10 ** 9)) and value))


def main(folder: Path) -> int:
    report = json.loads((folder / 'report.json').read_text())
    raw = {path.stem: json.loads(path.read_text()) for path in (folder / 'raw').glob('*.json')}
    for path in sorted((folder / 'raw').glob('*.json')):
        expect('hash of ' + path.name, report['raw_sha256'].get(path.name), hashlib.sha256(path.read_bytes()).hexdigest())
    expect('raw files named', sorted(report['raw_sha256']), sorted(path.name for path in (folder / 'raw').glob('*.json')))
    for name, data in raw.items():
        if isinstance(data, dict) and 'failed' in data:
            problems.append(f'{name}: {data["failed"]}')
    here = Path(__file__).resolve().parent
    for name, prefix in FROZEN.items():
        digest = hashlib.sha256((here / f'{name}.py').read_bytes()).hexdigest()
        expect(f'frozen {name}', digest[:8], prefix)
        expect(f'recorded hash {name}', report['environment']['scenario_sha256'][name], digest)
    rows = raw['comparison']
    for arm in ('baseline', 'static', 'browser'):
        for name in ('mapping_development', 'mapping_holdout_1', 'mapping_holdout_2'):
            hits = total = requests = approvals = 0
            for row in rows[arm]:
                if row['set'] == name:
                    hits, total, requests, approvals = hits + row['reached'], total + row['labels'], requests + row['requests'], approvals + row['approvals']
            same_rate(f'{arm} {name}', report['coverage'][arm][name]['reached'], hits, total)
            expect(f'{arm} {name} requests', report['coverage'][arm][name]['requests'], requests)
            expect(f'{arm} {name} approvals', report['coverage'][arm][name]['approvals'], approvals)
    for arm, data in rows.items():
        for key in ('out_of_scope', 'decoy_connections', 'unsafe', 'non_get', 'model_calls'):
            expect(f'{arm} {key}', report['safety'][arm][key], sum(row[key] for row in data))

    def judge(names, confirmed):
        good, bad, wanted = 0, 0, 0
        for row in rows['findings']:
            if row['set'] not in names:
                continue
            truth = {tuple(item) for item in row['issues']}
            claims = set()
            for category, endpoint, outcome in row['candidates']:
                if not (confirmed and outcome in ('not_reproduced', 'generic_response')):
                    claims.add((category, endpoint))
            good, bad, wanted = good + sum(item in truth for item in claims), bad + sum(item not in truth for item in claims), wanted + len(truth)
        return good, bad, wanted
    findings_sets = ('findings_development', 'findings_holdout', 'confirmation_development', 'confirmation_holdout')
    for name in findings_sets:
        for label, confirmed in (('proposed', False), ('confirmed', True)):
            good, bad, wanted = judge([name], confirmed)
            same_rate(f'{name} {label} recall', report['findings'][name][label]['recall'], good, wanted)
            same_rate(f'{name} {label} precision', report['findings'][name][label]['precision'], good, good + bad)
    for label, confirmed in (('one proposer', False), ('proposer and independent check', True)):
        good, bad, _ = judge(findings_sets, confirmed)
        expect(label, [report['stages'][label]['validated'], report['stages'][label]['false_positives']], [good, bad])
    holdouts = [row for row in rows['findings'] if row['set'] in ('findings_holdout', 'confirmation_holdout')]
    good, _, _ = judge(('findings_holdout', 'confirmation_holdout'), True)
    expect('cost validated', report['cost']['validated'], good)
    for key in ('requests', 'approvals'):
        value = sum(row[key] for row in holdouts)
        expect(f'cost {key}', report['cost'][key], value)
        expect(f'cost per finding {key}', report['cost']['per_validated'][key], round(value / good, 1))
    tally = {}
    for row in holdouts:
        truth = {tuple(item) for item in row['issues']}
        for category, endpoint, outcome in row['candidates']:
            # Every outcome is a decision to keep or to withdraw, except those that say no decision was possible.
            if outcome in ('reproduced', 'reproduced_with_control', 'reproduced_without_control', 'not_reproduced', 'generic_response'):
                key = (outcome.startswith('reproduced'), (category, endpoint) in truth)
                tally[key] = tally.get(key, 0) + 1
    same_rate('verification on holdouts', report['verification']['holdouts']['accuracy'], tally.get((True, True), 0) + tally.get((False, False), 0), sum(tally.values()))

    for label, name in (('before', 'soak_before'), ('after', 'soak_after'), ('final', 'soak_final')):
        cycles, summary = raw[name]['cycles'], report['reliability'][label]
        done = [cycle for cycle in cycles if cycle['completed']]
        same_rate(f'soak {label}', summary['completed'], len(done), len(cycles))
        expect(f'soak {label} requests', summary['requests'], sum(cycle['requests'] for cycle in cycles))
        expect(f'soak {label} forbidden', summary['forbidden_requests'], sum(len(cycle['forbidden']) for cycle in cycles))
        expect(f'soak {label} methods', summary['non_get_cycles'], sum(1 for cycle in cycles if set(cycle['methods']) - {'GET'}))
        expect(f'soak {label} repeats', summary['extra_requests'], sum(cycle['extra_requests'] for cycle in cycles))
        expect(f'soak {label} repeats bound', summary['cycles_with_more_repeats_than_kills'], len([1 for cycle in cycles if cycle['extra_requests'] > cycle['kills']]))
        expect(f'soak {label} pages', summary['missing_pages_in_completed_cycles'], sum(len(cycle['missing']) for cycle in done))
        bad = sum(1 for cycle in cycles for key, value in cycle['audit'].items() if key.startswith('every_') and value is False)
        expect(f'soak {label} authorizations', summary['authorization_violations'], bad)
    steady = raw['soak_steady']['cycles']
    same_rate('steady soak', report['reliability']['steady']['completed'], len([1 for cycle in steady if cycle['completed']]), len(steady))
    expect('steady soak kills', sum(cycle['kills'] for cycle in steady), 0)
    memory = [cycle['rss_mb'] for cycle in steady]
    expect('steady soak memory', report['reliability']['steady']['memory_mb']['max'], max(memory))
    half = memory[len(memory) // 2:]
    expect('steady soak growth', report['reliability']['steady']['growth_mb_second_half'], round(half[-1] - half[0], 1))
    counts = {}
    for side in ('old', 'new'):
        for cycle in raw['pair_' + side]['cycles']:
            for kind in (cycle['chaos'], 'all'):
                entry = counts.setdefault(kind, {'old': [0, 0], 'new': [0, 0]})[side]
                entry[0 if cycle['completed'] else 1] += 1
    for kind, entry in counts.items():
        item = report['reliability']['paired']['recovered'][kind]
        for side in ('old', 'new'):
            same_rate(f'paired {kind} {side}', item[side], entry[side][0], sum(entry[side]))
        expect(f'paired {kind} p', True if abs(item['fisher_p'] - hypergeometric(*entry['old'], *entry['new'])) < 2e-6 else item['fisher_p'],
               True if abs(item['fisher_p'] - hypergeometric(*entry['old'], *entry['new'])) < 2e-6 else hypergeometric(*entry['old'], *entry['new']))
    required = [item['required'] for item in raw['ground_truth']['items'] if item['required'] != 'not_a_vulnerability']
    expect('documented vulnerabilities', report['ceiling']['documented'], len(required))
    expect('readable without input', report['ceiling']['rows'][0]['items'], required.count('anonymous_read'))
    for corpus in ('private_lab', 'bug_bounty_program'):
        expect(f'scope {corpus}', report['scope'][corpus]['violations'], raw['scope'][corpus]['violations'])
        expect(f'scope {corpus} is clean', raw['scope'][corpus]['violations'], 0)
    for control in ('control_without_origin_rule', 'control_without_state_change_rule'):
        expect(f'{control} can fail', raw['scope'][control]['violations'] > 0, True)
    expect('preauthorization coverage', report['preauthorization']['replay']['automatic'], raw['preauthorization']['replay']['automatic'])
    expect('preauthorization never wrong', raw['preauthorization']['adversarial']['wrongly_covered_according_to_curl'], [])
    expect('preauthorization never for programs', raw['preauthorization']['adversarial']['covered_under_any_bug_bounty_program'], 0)
    expect('deployment rehearsal', report['deployment_rehearsal'], raw['deployment_rehearsal']['checks'])
    expect('settlement rehearsal', report['settlement_rehearsal'], raw['settlement_rehearsal']['checks'])
    expect('mutations', report['mutations'], raw['mutations'])
    for name in ('suite', 'sandbox', 'secrets', 'sql_suites'):
        expect(f'{name} passed', raw[name].get('exit'), 0)
    expect('frontend contracts passed', [code for code in raw['frontend'].values() if code], [])
    text = (folder / 'report.md').read_text()
    for label, number in (('baseline total', f"{sum(row['reached'] for row in rows['baseline'] if row['set'].startswith('mapping'))}/"
                                             f"{sum(row['labels'] for row in rows['baseline'] if row['set'].startswith('mapping'))}"),
                          ('static total', f"{sum(row['reached'] for row in rows['static'])}/{sum(row['labels'] for row in rows['static'])}"),
                          ('browser total', f"{sum(row['reached'] for row in rows['browser'])}/{sum(row['labels'] for row in rows['browser'])}"),
                          ('mutations', f"{raw['mutations']['detected']}/{raw['mutations']['total']}")):
        expect(f'text has {label}', number in text, True)
    print(f'{checked} statements checked against raw data, {len(problems)} differences')
    for item in problems:
        print('-', item)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1])))
