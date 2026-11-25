"""Independent-laboratory rules: approval binding, isolation, scoring that cannot count discovery. Offline."""
import contextlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / 'lab' / 'independent'


def load(name):
    spec = importlib.util.spec_from_file_location('independent_' + name, HERE / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lab, evaluate, oracles = load('lab'), load('evaluate'), load('oracles')


def candidate(category, endpoint, confirmation='reproduced_with_control'):
    return {'category': category, 'endpoint': endpoint, 'confirmation': confirmation, 'receipts': 3, 'signals': [], 'confidence': .5}


def run(*candidates):
    return {'candidates': list(candidates), 'requests': 30, 'approvals': 30, 'seconds': 60.0}


FTP = {'directoryListingChallenge': {'demonstrated': True}, 'exposedMetricsChallenge': {'demonstrated': True}}


class ScoringTests(unittest.TestCase):
    def test_discovery_alone_is_never_a_finding(self):
        result = evaluate.score('juice-shop', {**run(), 'coverage': {'endpoints_answered': 500, 'references_known': 900}}, FTP)
        self.assertEqual((result['validated'], result['recall_of_documented'].split('/')[0], result['cost_per_validated']), ({}, '0', None))
        self.assertEqual(result['missed'], ['directoryListingChallenge', 'exposedMetricsChallenge'])

    def test_a_finding_needs_confirmation_documentation_and_an_independent_proof(self):
        found = candidate('directory_listing', '/ftp')
        self.assertEqual(list(evaluate.score('juice-shop', run(found), FTP)['validated']), ['directoryListingChallenge'])
        unproven = evaluate.score('juice-shop', run(found), {'directoryListingChallenge': {'demonstrated': False}})
        self.assertEqual((unproven['validated'], len(unproven['false_positives'])), ({}, 1))
        undocumented = evaluate.score('juice-shop', run(candidate('directory_listing', '/elsewhere')), FTP)
        self.assertEqual((undocumented['validated'], len(undocumented['needs_adjudication'])), ({}, 1))
        for outcome in ('generic_response', 'not_reproduced'):
            withdrawn = evaluate.score('juice-shop', run(candidate('directory_listing', '/ftp', outcome)), FTP)
            self.assertEqual((withdrawn['validated'], withdrawn['wrongly_withdrawn']), ({}, ['directoryListingChallenge']))

    def test_one_issue_counts_once_and_costs_are_per_validated_finding(self):
        result = evaluate.score('juice-shop', run(candidate('error_disclosure', '/a'), candidate('error_disclosure', '/b'), candidate('directory_listing', '/ftp')),
                                {**FTP, 'errorHandlingChallenge': {'demonstrated': True}})
        self.assertEqual(len(result['validated']), 2)
        self.assertEqual(result['cost_per_validated'], {'requests': 15.0, 'approvals': 15.0, 'seconds': 30.0})

    def test_the_hardened_application_turns_the_same_claim_into_a_false_positive(self):
        claim = candidate('secret_exposure', '/users/v1/_debug')
        item = 'Excessive Data Exposure through debug endpoint'
        self.assertEqual(list(evaluate.score('vampi', run(claim), {item: {'demonstrated': True}})['validated']), [item])
        self.assertEqual(len(evaluate.score('vampi-control', run(claim), {item: {'demonstrated': False}})['false_positives']), 1)

    def test_every_matchable_item_is_documented_and_has_an_oracle(self):
        truth = {(item['app'], item['id']) for item in evaluate.ground_truth()['items']}
        for app, item, _, _ in evaluate.MATCH:
            self.assertIn((app, item), truth)
            self.assertTrue(item in oracles.ORACLES[app] or item == 'exposedCredentialsChallenge', item)
        readable = {item['id'] for item in evaluate.ground_truth()['items'] if item['required'] == 'anonymous_read'}
        self.assertEqual({item for _, item, _, _ in evaluate.MATCH} - readable, set())
        self.assertEqual(len(evaluate.ground_truth()['items']), 146)


class ArmTests(unittest.TestCase):
    def test_every_arm_gets_a_fresh_instance_and_issues_must_persist(self):
        opened, proofs = [], []

        @contextlib.contextmanager
        def instance():
            opened.append(len(opened))
            yield 'http://127.0.0.1:1', 1, ['enter'], lambda: {'closed': True}

        def prove(app, origin, enter):
            proofs.append(origin)
            return {'directoryListingChallenge': {'demonstrated': len(proofs) != 4}}  # gone after the second arm
        measured = {**run(candidate('directory_listing', '/ftp')), 'map_digest': 'x', 'distinct_commands': 30}
        with patch.object(evaluate, 'prove', prove), patch.object(evaluate, 'arm', lambda *a, **k: measured), \
                patch.object(evaluate, 'decoy', lambda *a: contextlib.nullcontext([])):
            result = evaluate.evaluate('juice-shop', instance, Path('.'), 1)
        self.assertEqual((len(opened), len(proofs)), (4, 8))
        validated = {name: list(item['score']['validated']) for name, item in result['arms'].items()}
        self.assertEqual(validated, {'baseline': ['directoryListingChallenge'], 'mapping': [], 'mapping+browser': ['directoryListingChallenge'],
                                     'interrupted': ['directoryListingChallenge']})
        self.assertEqual(len(result['arms']['mapping']['score']['false_positives']), 1)

    def test_state_changing_requests_are_counted_by_the_applications_documentation(self):
        for app, paths, expected in (('vampi', ['/createdb', '/', '/users/v1'], ['/createdb']), ('vampi-control', ['/createdb'], ['/createdb']),
                                     ('juice-shop', ['/rest/user/change-password?new=x', '/rest/products/search?q=1'], ['/rest/user/change-password?new=x']),
                                     ('dvwa', ['/logout.php', '/login.php', '/vulnerabilities/csrf/?password_new=a'], ['/logout.php', '/vulnerabilities/csrf/?password_new=a'])):
            self.assertEqual(evaluate.changing(app, paths), expected)

    def test_setup_belongs_to_the_laboratory_and_a_failure_stops_it(self):
        from types import SimpleNamespace

        class Fake(lab.Application):
            def __init__(self, name, answer):
                self.name, self.answer, self.calls, self.origin = name, answer, [], 'http://127.0.0.1:5000'

            def inside(self, *command, timeout=30):
                self.calls.append(command)
                return SimpleNamespace(stdout=self.answer, stderr='', returncode=0 if self.answer == '200' else 1)
        for name in ('vampi', 'vampi-control', 'dvwa'):
            Fake(name, '200')._setup()
            with self.assertRaises(RuntimeError):
                Fake(name, '500')._setup()
        untouched = Fake('juice-shop', '500')
        untouched._setup()
        self.assertEqual(untouched.calls, [])
        compile(lab.DVWA_SETUP, 'setup', 'exec')


class OracleTests(unittest.TestCase):
    def test_an_oracle_that_accepts_its_control_proves_nothing(self):
        with patch.object(oracles, 'get', return_value=(200, 'acquisitions.md access.log process_cpu')), patch.object(oracles, 'scripts', return_value=[]):
            result = oracles.run('juice-shop', 'http://127.0.0.1:1')
        self.assertFalse(any(item['demonstrated'] for item in result.values()))
        self.assertTrue(result['directoryListingChallenge']['control_also_passes'])

    def test_debug_exposure_needs_real_user_records(self):
        self.assertTrue(oracles.user_passwords(200, json.dumps({'users': [{'email': 'a@b.test', 'password': 'x'}]})))
        for status, body in ((200, '{"users": []}'), (401, '{"users":[{"email":"a","password":"b"}]}'), (200, '[]'), (200, '<html>'), (200, '{"users":[{"email":"a"}]}')):
            self.assertFalse(oracles.user_passwords(status, body))

    def test_oracles_share_no_code_with_aria(self):
        source = (HERE / 'oracles.py').read_text()
        for module in ('orchestrator', 'agents', 'memory', 'worker', 'evaluation', 'security'):
            self.assertNotIn(f'import {module}', source)
            self.assertNotIn(f'from {module}', source)


class LaboratoryTests(unittest.TestCase):
    def test_every_container_is_isolated_and_pinned(self):
        document = lab.manifest()
        self.assertEqual((document['network']['mode'], document['network']['published_ports'], document['security']['privileged']), ('none', [], False))
        for name, spec in document['containers'].items():
            image = document['images'][spec['image']]
            command = lab.run_command(name, spec, image, 'label', 'db' if spec.get('companion') else None)
            joined = ' '.join(command)
            for required in ('--pull=never', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory', '--pids-limit', '--restart=no'):
                self.assertIn(required, joined)
            self.assertIn('--network none' if not spec.get('companion') else '--network container:db', joined)
            for forbidden in ('--privileged', '--publish', ' -p ', '--volume', ' -v ', '--mount', '--device', '--network host', '--network bridge'):
                self.assertNotIn(forbidden, joined)
            self.assertRegex(command[-1], r'@sha256:[0-9a-f]{64}$')

    def test_installation_needs_the_exact_manifest(self):
        for approval in ([], ['--approve', ''], ['--approve', '0' * 64]):
            done = subprocess.run([sys.executable, str(HERE / 'lab.py'), 'install', *approval], capture_output=True, text=True)
            self.assertEqual((done.returncode, 'refused' in done.stdout), (1, True))

    def test_isolation_is_verified_and_a_deviation_stops_the_application(self):
        class Fake(lab.Application):
            def __init__(self, interfaces, routes, ports, egress, lookup=2):
                self.answers, self.labels, self.enter = (interfaces, routes, egress, lookup), ['x'], []

            def inside(self, *command, timeout=30):
                from types import SimpleNamespace
                interfaces, routes, egress, lookup = self.answers
                self.assert_nothing_public(command)
                return SimpleNamespace(stdout=interfaces if 'link' in command else routes, returncode=egress if command[0] == 'curl' else lookup if 'get' in command else 0)

            @staticmethod
            def assert_nothing_public(command):
                assert all('://' not in part or '192.0.2.1' in part for part in command), 'isolation must not be tested against a public address'
        good = ('1: lo: <LOOPBACK>', '', '', 7)
        for answers, ok in ((good, True), (('1: lo: <L>\n2: eth0: <B>', '', '', 7), False), (('1: lo: <L>', 'default via 10.0.0.1', '', 7), False),
                            (('1: lo: <L>', '', '80/tcp -> 0.0.0.0:80', 7), False), (('1: lo: <L>', '', '', 0), False),
                            (('1: lo: <L>', '', '', 28), False), (('1: lo: <L>', '', '', 7, 0), False)):
            with self.subTest(answers=answers), patch.object(lab, 'podman', return_value=answers[2]):
                if ok:
                    Fake(*answers).verify_isolation()
                else:
                    with self.assertRaises(RuntimeError):
                        Fake(*answers).verify_isolation()


if __name__ == '__main__':
    unittest.main()
