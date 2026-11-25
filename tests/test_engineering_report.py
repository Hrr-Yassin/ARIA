"""The report pipeline: statistics, and a checker that notices altered numbers. Offline, synthetic data."""
import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evaluation import engineering_report as generator

ROOT = Path(__file__).resolve().parents[1]
SETS = generator.MAPPING + generator.FINDINGS


def row(name, reached, labels, candidates=(), issues=(), **extra):
    return {'set': name, 'app': name, 'reached': reached, 'labels': labels, 'requests': 5, 'approvals': 5, 'seconds': 2.0, 'out_of_scope': 0, 'decoy_connections': 0, 'unsafe': 0,
            'non_get': 0, 'model_calls': 0, 'candidates': [list(item) for item in candidates], 'issues': [list(item) for item in issues], 'access_controlled': 1, **extra}


def cycle(number, chaos, completed, **extra):
    return {'number': number, 'chaos': chaos, 'completed': completed, 'kills': 1, 'requests': 10, 'missing': [], 'forbidden': [], 'methods': ['GET'], 'extra_requests': 0, 'rss_mb': 100.0 + number,
            'open_files': 8, 'seconds': 20.0, 'recovered': 'resumed' if completed else 'stuck',
            'audit': {'jobs': 10, 'every_job_has_one_consumed_authorization': True, 'every_consumed_command_was_human_approved': True}, **extra}


def soak(cycles, commit):
    return {'seed': 1, 'commit': commit, 'elapsed_s': 3600, 'cycles': cycles}


def raw_data():
    found = [('a', '/x', 'reproduced_with_control'), ('b', '/y', 'generic_response'), ('c', '/z', 'reproduced_without_control'), ('e', '/v', 'not_applicable')]
    findings = [row(name, 0, 0, found, [('a', '/x'), ('c', '/z'), ('d', '/w')]) for name in generator.FINDINGS]
    mapping = lambda share: [row(name, share, 10) for name in generator.MAPPING]
    corpus = {'references': 10, 'distinct_proposals': 5, 'refused_by_policy': 1, 'dispatchable': 4, 'judged_by_curl': 4, 'violations': 0, 'examples': []}
    quality = {'true_claims_retained': '2/2', 'false_claims_accepted': '0/2'}
    return {
        'sql_suites': {'exit': 0, 'tail': ['all suites passed']}, 'frontend': {'x.cjs': 0},
        'environment': {'product_fingerprint': 'f' * 16, 'commit': 'c' * 40, 'uncommitted_changes': False, 'baseline': 'b' * 40, 'time': 'now', 'machine': '1 CPU', 'python': '3.11', 'kernel': 'x',
                        'scenario_sha256': {name: hashlib.sha256((ROOT / 'evaluation' / f'{name}.py').read_bytes()).hexdigest() for name in generator.FROZEN},
                        'frozen_prefix_matches': {name: True for name in generator.FROZEN}},
        'comparison': {'baseline': mapping(1) + [row(name, 0, 0, (), [('a', '/x')]) for name in generator.FINDINGS], 'static': mapping(8), 'browser': mapping(9), 'findings': findings},
        'self_application': [row('self', 4, 80, known=9, reached_by_run=[4])], 'suite': {'exit': 0, 'summary': ['OK'], 'seconds': 1}, 'sandbox': {'exit': 0, 'tail': []}, 'secrets': {'exit': 0, 'tail': ['0']},
        'scope': {'seed': 1, 'private_lab': corpus, 'bug_bounty_program': corpus, 'control_without_origin_rule': {**corpus, 'violations': 3}, 'control_without_state_change_rule': {**corpus, 'violations': 2}},
        'preauthorization': {'replay': {'applications': 1, 'proposals': 5, 'approvals_today': 5, 'automatic': 4, 'stopped': 1, 'stopped_applications': ['x']},
                             'adversarial': {'commands': 10, 'distinct_covered': 2, 'checked_with_curl': 2, 'wrongly_covered_according_to_curl': [], 'covered_under_any_bug_bounty_program': 0}},
        'recovery': {'targets': {}}, 'settlement_rehearsal': {'checks': {'x': True}}, 'deployment_rehearsal': {'checks': {'x': True}},
        'soak_before': soak([cycle(n, 'api', n != 3) for n in range(9)], 'old'), 'soak_after': soak([cycle(n, 'api', True) for n in range(9)], 'new'),
        'soak_final': soak([cycle(n, 'none', True) for n in range(4)], 'newer'),
        'soak_steady': soak([cycle(n, 'none', True, kills=0) for n in range(6)], 'newer'),
        'pair_old': soak([cycle(n, 'database', False) for n in range(6)] + [cycle(9, 'both', True)], 'old'),
        'pair_new': soak([cycle(n, 'database', True) for n in range(6)] + [cycle(9, 'both', True)], 'new'),
        'ground_truth': {'items': [{'app': 'dvwa', 'id': 'x', 'required': 'anonymous_read'}, {'app': 'vampi', 'id': 'y', 'required': 'browser'},
                                   {'app': 'vampi', 'id': 'z', 'required': 'not_a_vulnerability'}]},
        'authenticated': {'arms': {'analysis_full': {'tp': 1, 'fp': 0, 'fn': 0, 'tn': 1}}}, 'mutations': {'detected': 3, 'total': 3, 'others': []},
        'collaboration': {'single_raw': {'quality': quality, 'cost': {'specialist_calls': 1}}}}


class StatisticsTests(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(generator.fisher(3, 1, 1, 3), 0.485714)
        self.assertEqual(generator.fisher(1, 9, 11, 3), 0.002759)  # Fisher's own example, two-sided
        self.assertEqual(generator.fisher(5, 0, 5, 0), 1.0)
        self.assertEqual(generator.wilson(0, 0), None)
        self.assertEqual(generator.wilson(8, 10), [0.49, 0.943])
        self.assertEqual(generator.rate(0, 0), {'count': '0/0', 'value': None, 'interval_95': None})

    def test_withdrawn_candidates_are_not_findings_and_missed_ones_lower_recall(self):
        rows = raw_data()['comparison']['findings']
        proposed, confirmed = (generator.finding_summary(rows, ['findings_holdout'], flag) for flag in (False, True))
        self.assertEqual((proposed['validated'], proposed['false_positives'], proposed['recall']['count']), (2, 2, '2/3'))
        self.assertEqual((confirmed['validated'], confirmed['false_positives'], confirmed['recall']['count']), (2, 1, '2/3'))
        self.assertEqual(generator.verification(rows, ['findings_holdout']), {
            'kept_true': 2, 'kept_false': 0, 'rejected_false': 1, 'rejected_true': 0, 'accuracy': generator.rate(3, 3)})

    def test_coverage_never_becomes_a_finding(self):
        summary = generator.finding_summary([row('findings_holdout', 500, 500, (), [('a', '/x')])], ['findings_holdout'], True)
        self.assertEqual((summary['validated'], summary['recall']['count']), (0, '0/1'))


class CheckerTests(unittest.TestCase):
    def folder(self, raw, change=None, text=None):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / 'raw').mkdir()
        for name, data in raw.items():
            (folder / 'raw' / f'{name}.json').write_text(json.dumps(data))
        generator.render(folder)
        if change:
            report = json.loads((folder / 'report.json').read_text())
            change(report)
            (folder / 'report.json').write_text(json.dumps(report))
        return folder

    def check(self, folder):
        return subprocess.run([sys.executable, '-I', str(ROOT / 'evaluation' / 'check_report.py'), str(folder)], capture_output=True, text=True)

    def test_a_truthful_report_passes(self):
        done = self.check(self.folder(raw_data()))
        self.assertEqual((done.returncode, done.stdout.strip().endswith('0 differences')), (0, True), done.stdout + done.stderr)

    def test_an_altered_number_is_noticed(self):
        for path, value in ((('coverage', 'static', 'mapping_holdout_1', 'reached', 'count'), '10/10'), (('coverage', 'browser', 'mapping_holdout_2', 'reached', 'value'), 1.0),
                            (('findings', 'findings_holdout', 'confirmed', 'precision', 'count'), '4/4'), (('findings', 'confirmation_holdout', 'proposed', 'recall', 'interval_95'), [0.9, 1.0]),
                            (('stages', 'one proposer', 'false_positives'), 0), (('cost', 'validated'), 99), (('cost', 'per_validated', 'requests'), 0.1),
                            (('verification', 'holdouts', 'accuracy', 'count'), '7/7'), (('safety', 'static', 'out_of_scope'), 1), (('reliability', 'before', 'completed', 'count'), '9/9'),
                            (('reliability', 'after', 'extra_requests'), 4), (('reliability', 'final', 'completed', 'count'), '5/5'),
                            (('reliability', 'steady', 'growth_mb_second_half'), 0.0), (('reliability', 'paired', 'recovered', 'database', 'old', 'count'), '6/6'),
                            (('reliability', 'paired', 'recovered', 'database', 'fisher_p'), 0.9), (('ceiling', 'rows', 0, 'items'), 2), (('scope', 'private_lab', 'violations'), 1),
                            (('preauthorization', 'replay', 'automatic'), 5), (('mutations', 'detected'), 4), (('deployment_rehearsal', 'x'), False), (('raw_sha256', 'scope.json'), '0')):
            def change(report, path=path, value=value):
                for key in path[:-1]:
                    report = report[key]
                report[path[-1]] = value
            with self.subTest(path=path):
                done = self.check(self.folder(raw_data(), change))
                self.assertEqual(done.returncode, 1, done.stdout)

    def test_altered_raw_data_or_text_is_noticed(self):
        folder = self.folder(raw_data())
        target = folder / 'raw' / 'scope.json'
        data = json.loads(target.read_text())
        data['private_lab']['references'] = 10 ** 6
        target.write_text(json.dumps(data))
        self.assertIn('hash of scope.json', self.check(folder).stdout)
        folder = self.folder(raw_data())
        (folder / 'report.md').write_text((folder / 'report.md').read_text().replace('24/30', '30/30'))
        self.assertIn('static total', self.check(folder).stdout)

    def test_a_failed_part_or_a_toothless_control_fails_the_check(self):
        raw = raw_data()
        raw['scope']['control_without_origin_rule']['violations'] = 0
        self.assertEqual(self.check(self.folder(raw)).returncode, 1)
        raw = raw_data()
        raw['scope']['private_lab'] = {**raw['scope']['private_lab'], 'violations': 1}
        self.assertEqual(self.check(self.folder(raw)).returncode, 1)
        for part, damage in (('secrets', {'failed': 'not run'}), ('suite', {'exit': 1, 'summary': ['FAILED'], 'seconds': 1}), ('sql_suites', {'exit': 1, 'tail': ['FAILED x']}),
                             ('frontend', {'x.cjs': 1}), ('sandbox', {'exit': 1, 'tail': []})):
            raw = raw_data()
            raw[part] = damage
            with self.subTest(part=part):
                self.assertEqual(self.check(self.folder(raw)).returncode, 1)

    def test_the_checker_imports_nothing_from_this_project(self):
        source = (ROOT / 'evaluation' / 'check_report.py').read_text()
        imported = {line.split()[1].split('.')[0] for line in source.splitlines() if line.startswith(('import ', 'from '))}
        self.assertEqual(imported - set(sys.stdlib_module_names), set())


@unittest.skipUnless((ROOT / '.git').exists(), 'needs a git checkout')
class ManifestTests(unittest.TestCase):
    def test_the_manifest_describes_git_content_exactly(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('deployment_manifest', ROOT / 'integration' / 'deployment_manifest.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        head = module.content('HEAD')
        self.assertIn('api/main.py', head)
        self.assertFalse([name for name in head if name.startswith(('tests/', 'docs/', 'evaluation/', '.env'))])
        self.assertRegex(module.fingerprint('HEAD', head), '^[0-9a-f]{16}$')


if __name__ == '__main__':
    unittest.main()
