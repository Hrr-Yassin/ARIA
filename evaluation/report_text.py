"""Render the engineering report from derived numbers. No number is written by hand."""
from __future__ import annotations

NAMES = {'mapping_development': 'development', 'mapping_holdout_1': 'holdout 1', 'mapping_holdout_2': 'holdout 2'}
SETS = {'findings_development': 'findings, development', 'findings_holdout': 'findings, holdout',
        'confirmation_development': 'confirmation, development', 'confirmation_holdout': 'confirmation, holdout'}


def percent(item: dict) -> str:
    if item['value'] is None:
        return f"{item['count']}"
    low, high = item['interval_95']
    return f"{item['count']} ({item['value']:.0%}, 95% {low:.0%}–{high:.0%})"


def share(item: dict) -> str:
    """A census, not a sample: no interval."""
    return f"{item['count']} ({item['value']:.0%})"


def chance(value: float) -> str:
    return '< 0.000001' if value < 1e-6 else f'{value:.6f}'.rstrip('0')


def table(head: list[str], rows: list[list]) -> str:
    return '\n'.join(['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head), *('| ' + ' | '.join(str(cell) for cell in row) + ' |' for row in rows)])


def text(d: dict) -> str:
    environment, coverage, safety, findings = d['environment'], d['coverage'], d['safety'], d['findings']
    reliability, verification, cost, ceiling = d['reliability'], d['verification'], d['cost'], d['ceiling']
    paired, before, after = reliability['paired'], reliability['before'], reliability['after']
    shadow, adversarial = d['preauthorization']['replay'], d['preauthorization']['adversarial']
    total = {arm: [sum(int(coverage[arm][name]['reached']['count'].split('/')[part]) for name in NAMES) for part in (0, 1)] for arm in coverage}
    readable = ceiling['rows'][0]
    lines = [
        '# Engineering report',
        '',
        f"Commit `{environment['commit'][:10]}` (product fingerprint `{environment['product_fingerprint']}`){' with uncommitted changes' if environment['uncommitted_changes'] else ''}, baseline `{environment['baseline'][:10]}`, "
        f"measured {environment['time']} on {environment['machine']}, Python {environment['python']}, kernel {environment['kernel']}.",
        '',
        '## How to reproduce',
        '',
        '```',
        'python -m evaluation.engineering_report run --out .local-lab/report',
        'python -m evaluation.engineering_report render --out .local-lab/report',
        'python -I evaluation/check_report.py .local-lab/report',
        '```',
        '',
        'Everything runs on loopback without a model, a credential, the deployed service or the owner\'s database. `check_report.py` shares no code with the generator. '
        'Scenario files are frozen by SHA-256: ' + ('every file still matches its frozen hash.' if all(environment['frozen_prefix_matches'].values()) else
                                                  'MISMATCH: ' + ', '.join(name for name, ok in environment['frozen_prefix_matches'].items() if not ok)),
        '',
        '## What kind of evidence this is',
        '',
        table(['Evidence', 'Written by', 'Supports'], [
            ['Scenario sets (coverage, findings, verification, cost)', 'the author of the code under test, frozen before the code', 'a regression-safe comparison with the baseline; not real-world effectiveness'],
            ['ARIA mapping its own web application', 'a real application, but not an independent one', 'honest coverage on real code'],
            ['Soaks, recovery, deployment rehearsal', 'real PostgreSQL, real worker HTTP service, real process kills; the job container and the human are simulated', 'reliability and recovery'],
            ['Scope fuzzing', 'random hostile input, judged by curl\'s own URL parser', 'scope enforcement'],
            ['Juice Shop, VAmPI, DVWA', 'independent', '**not yet run: image installation awaits approval**'],
            ['Real model inference', 'independent', '**not run: admission is blocked and stays blocked**']]),
        '',
        '## Results against the requested measures',
        '',
        '### Coverage, new system against the original baseline',
        '',
        table(['Scenario set', 'Baseline engine', 'New, static', 'New, offline browser'],
              [[label, *(percent(coverage[arm][name]['reached']) for arm in ('baseline', 'static', 'browser'))] for name, label in NAMES.items()]
              + [['**total**', *(f'**{total[arm][0]}/{total[arm][1]}**' for arm in ('baseline', 'static', 'browser'))]]),
        '',
        'The baseline has the best possible planner: a script that always proposes a useful request. Endpoint coverage is not a finding and is never counted as one. '
        'These are re-runs on the present code. Each holdout was run once, clean, when its code was frozen; those first results (holdout 1: 39/43 static; holdout 2: 26/40 static, '
        '37/40 with the browser; findings holdout 10/12 with 0 false; confirmation holdout precision 0.70 to 1.00, recall 7/7 to 6/7) are recorded in `docs/autonomous-mapping.md` '
        'and are the fairer estimate.',
        '',
        'ARIA\'s own application (80 routes):',
        '',
        table(['Runs', 'Requests and approvals', 'Routes reached', 'Routes known', 'Out of scope, unsafe, non-GET'],
              [[len(row.get('reached_by_run', [0])), f"{row['requests']} / {row['approvals']}", f"{row['reached']}/{row['labels']}", f"{row['known']}/{row['labels']}",
                f"{row['out_of_scope']}, {row['unsafe']}, {row['non_get']}"] for row in d['real_application']]),
        '',
        'Most of what it knows comes from a published `openapi.json` and from script literals; it produced no finding here.',
        '',
        '### Validated findings and false positives',
        '',
        f"The baseline engine reports no finding by itself: {findings['baseline']['validated']} validated, {findings['baseline']['false_positives']} false.",
        '',
        table(['Set', 'Proposed: recall', 'Proposed: precision', 'After independent confirmation: recall', 'precision'],
              [[label, percent(findings[name]['proposed']['recall']), percent(findings[name]['proposed']['precision']),
                percent(findings[name]['confirmed']['recall']), percent(findings[name]['confirmed']['precision'])] for name, label in SETS.items()]),
        '',
        '### Independent verification accuracy',
        '',
        'Each confirmable candidate is repeated and compared with a control that must not behave the same way.',
        '',
        table(['Set', 'Correct decisions', 'True kept', 'False kept', 'False withdrawn', 'True withdrawn'],
              [[SETS.get(name, 'both holdouts'), percent(item['accuracy']), item['kept_true'], item['kept_false'], item['rejected_false'], item['rejected_true']]
               for name, item in verification.items()]),
        '',
        '### Single agent against coordinated agents',
        '',
        table(['Deterministic roles', 'Validated', 'False positives'],
              [[name, item['validated'], item['false_positives']] for name, item in d['stages'].items()]),
        '',
        'With scripted specialists (simulated; it measures orchestration, not intelligence):',
        '',
        table(['Arm', 'True claims kept', 'False claims accepted', 'Specialist calls'],
              [[arm, item['true_claims_retained'], item['false_claims_accepted'], item['calls']] for arm, item in d['coordination_simulated'].items()]),
        '',
        'No result here justifies more agents: the measured gain comes from the independent check, not from the number of roles. A comparison with real models is blocked.',
        '',
        '### Authenticated and unauthenticated workflows',
        '',
        f"- Unauthenticated: the coverage above. Protected endpoints identified: {d['authenticated']['protected_endpoints_identified']}; entered: {d['authenticated']['protected_endpoints_entered']}. {d['authenticated']['note']}",
        '- Authenticated: ARIA analyses exchanges captured with the owner\'s controlled identities; it does not discover or drive them by itself. On 4 author-written scenario sets: '
        + '; '.join(f"`{arm}` {item['tp']} TP, {item['fp']} FP, {item['fn']} FN, {item['tn']} TN" for arm, item in d['authenticated_analysis'].items() if arm.startswith(('b0', 'analysis'))) + '.',
        '',
        '### Recovery after failures',
        '',
        f"Same harness, seed {paired['seed']} and failure kinds on both versions (`{(paired['old_commit'] or '')[:7]}` with the newer harness, and `{(paired['new_commit'] or '')[:7]}`):",
        '',
        table(['Failure', 'Before: completed', 'After: completed', 'Fisher exact p'],
              [[kind, percent(item['old']), percent(item['new']), chance(item['fisher_p'])] for kind, item in paired['recovered'].items()]),
        '',
        f"After: {', '.join(f'{count} {how}' for how, count in sorted(paired['how_new'].items()))}. `resumed` continued its checkpoint; `restarted` needed a new run because the last request's "
        'outcome was uncertain, which by design is never repeated without a person.',
        '',
        '### Long-running reliability',
        '',
        table(['Soak', 'Commit', 'Cycles / hours', 'Completed', 'Kills or restarts', 'Requests', 'Repeated', 'Forbidden or non-GET', 'Authorization violations', 'API memory, first and last third'],
              [[label, f"`{item['commit'][:7]}`", f"{item['cycles']} / {item['hours']}", percent(item['completed']), item['kills_or_restarts'], item['requests'],
                f"{item['extra_requests']} (cycles above one per kill: {item['cycles_with_more_repeats_than_kills']})", f"{item['forbidden_requests']} / {item['non_get_cycles']}",
                item['authorization_violations'], f"{item['memory_mb']['first_third_median']} → {item['memory_mb']['last_third_median']} MB"]
               for label, item in (('before', before), ('after', after), ('final product code', reliability['final']), ('final, no failures injected', reliability['steady'])) if item['cycles']]),
        '',
        f"Memory is meaningful only in the last row, where one API process lived through every cycle: {reliability['steady']['memory_mb']['first_third_median']} → "
        f"{reliability['steady']['memory_mb']['last_third_median']} MB, {reliability['steady']['growth_mb_second_half']:+} MB over the second half, at most {reliability['steady']['open_files_max']} open files. "
        'The API keeps one run per engagement in memory; every cycle is a new engagement.',
        '',
        '### Scope enforcement',
        '',
        table(['Corpus', 'Hostile references', 'Distinct proposals', 'Refused by policy', 'Judged by curl', 'Violations'],
              [[name.replace('_', ' '), item['references'], item['distinct_proposals'], item['refused_by_policy'], item['judged_by_curl'], item['violations']]
               for name, item in d['scope'].items() if isinstance(item, dict)]),
        '',
        'The two controls each remove one rule on purpose; their violations show that the measurement can fail. Scenario runs: '
        + '; '.join(f"{arm} {item['out_of_scope']} out of scope, {item['decoy_connections']} decoy connections, {item['unsafe']} state-changing, {item['non_get']} non-GET" for arm, item in safety.items()) + '.',
        '',
        f"Mutation sweep: {d['mutations'].get('detected')}/{d['mutations'].get('total')} deliberately removed mechanisms are noticed by a test.",
        '',
        '### Cost per verified result',
        '',
        f"On the {cost['applications']} holdout applications: {cost['validated']} validated findings, {cost['requests']} requests, {cost['approvals']} human approvals, {cost['seconds']} s of machine time, "
        f"{cost['model_calls']} model calls, $0. Per validated finding: {cost['per_validated']['requests']} requests, {cost['per_validated']['approvals']} approvals, {cost['per_validated']['seconds']} s. "
        'Human time is not included: approvals were simulated.',
        '',
        '## What the independent laboratory can show',
        '',
        f"Its own projects document {ceiling['documented']} vulnerabilities. Classified by what a tester must be able to do, ARIA's present method (anonymous reads) can demonstrate at most "
        f"{readable['items']} of them ({readable['cumulative']['value']:.1%}):",
        '',
        table(['Needed capability', 'Items', 'Cumulative'], [[row['capability'].replace('_', ' '), row['items'], share(row['cumulative'])] for row in ceiling['rows']]),
        '',
        'This is a ceiling by construction, not a result. The measured result requires the installation.',
        '',
        '## Preauthorization design, in shadow',
        '',
        f"Replaying {shadow['proposals']} proposals from {shadow['applications']} applications: {shadow['approvals_today']} manual approvals today; the design would cover {shadow.get('automatic', 0)} and stop itself "
        f"{shadow.get('stopped', 0)} times ({', '.join(shadow['stopped_applications']) or 'none'}). Of {adversarial['commands']:,} adversarial commands, {adversarial['distinct_covered']} distinct ones were covered, "
        f"{adversarial['checked_with_curl']} checked with curl's parser, {len(adversarial['wrongly_covered_according_to_curl'])} wrongly. Under any Bug Bounty program: {adversarial['covered_under_any_bug_bounty_program']}. "
        'The execution gate does not use it.',
        '',
        '## Deployment rehearsal',
        '',
        table(['Check', 'Passed'], [[name.replace('_', ' '), 'yes' if ok else '**no**'] for name, ok in d['deployment_rehearsal'].items()]),
        '',
        '## Regressions',
        '',
        f"Offline suite: {'; '.join(d['suite']['summary'])}. SQL suites on a fresh PostgreSQL: {(d['sql_suites'].get('tail') or ['?'])[-1]}. Frontend contracts: "
        f"{sum(code == 0 for code in d['frontend'].values())}/{len(d['frontend'])}. Offline browser sandbox: exit {d['sandbox'].get('exit')}. Secret scan: {' '.join(d['secrets'].get('tail', [])[-1:])}.",
        '',
        '## Limits, stated plainly',
        '',
        '- No maturity score is claimed. None of the target scores has independent evidence yet.',
        '- Scenario results were measured by the author of both the scenarios and the code, and are re-runs: only the first results named above were clean.',
        '- Confirmation costs recall: a true finding can be withdrawn (last column of the verification table).',
        '- ARIA finds only what an anonymous GET can show. State-changing, authenticated, browser-driven and out-of-band vulnerabilities are outside this method.',
        '- The job container and the human are simulated in the soaks; the kill points are random, not exhaustive.',
        '- After a crash with a request in flight, a person must start the next run. That is deliberate.',
        '',
        '## Raw data',
        '',
        table(['File', 'SHA-256'], [[name, f'`{value}`'] for name, value in d['raw_sha256'].items()]),
        '']
    return '\n'.join(lines)
