"""Preauthorization evaluator: exact scope, limits, stops and fail-to-manual. Offline; the gate does not use it."""
import itertools
import random
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from orchestrator.investigation_frontier import command_for
from orchestrator.preauthorization import Grant, Use, evaluate, request_of, stop_condition

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
ORIGIN = 'http://192.168.77.20:8080'
BINDING = {'session_id': 's', 'owner_id': 'o', 'scope_digest': 'a' * 64, 'profile_revision': 3, 'auth_revision': 1, 'worker_epoch': 2}


def grant(**changes):
    return Grant(**{'version': 1, 'kind': 'private_lab_read_only_http', 'id': '0' * 8 + '-0000-4000-8000-' + '0' * 12, **BINDING, 'not_before': NOW - timedelta(minutes=5),
                    'expires_at': NOW + timedelta(hours=2), 'origins': ({'scheme': 'http', 'host': '192.168.77.20', 'port': 8080},), 'max_requests': 50,
                    'max_requests_per_minute': 20, 'min_interval_seconds': 1.0, 'max_consecutive_failures': 3, 'max_server_errors': 4,
                    'excluded_paths': ('/private',), 'reason': 'Laboratory mapping', **changes})


def context(**changes):
    profile = {'kind': 'private_lab', 'integrity': 'valid', 'revision': 3, 'isolation': {'network_isolated': True}}
    return {'session_id': 's', 'owner_id': 'o', 'scope_digest': 'a' * 64, 'auth_revision': 1, 'worker_epoch': 2, 'worker_blocked': False,
            'scope': {'targets': ['192.168.77.20'], 'ports': [8080], 'engagement_profile': profile}, **changes}


def decide(url=ORIGIN + '/a', command=None, uses=(), now=NOW, on=None, where=None):
    return evaluate(on or grant(), command_for(url) if command is None else command, context() if where is None else where, list(uses), now)


def use(seconds_ago, state='succeeded', status=200):
    return Use(NOW.timestamp() - seconds_ago, state, status)


class BindingTests(unittest.TestCase):
    def test_an_exact_mapping_request_is_covered(self):
        for role in ('map', 'repeat', 'control'):
            self.assertTrue(decide(command=command_for(ORIGIN + '/a/b?x=1', role)).automatic)

    def test_any_changed_binding_needs_a_person(self):
        for change in ({'session_id': 'x'}, {'owner_id': 'x'}, {'scope_digest': 'b' * 64}, {'auth_revision': 2}, {'worker_epoch': 3}, {'worker_blocked': True},
                       {'revoked': True}):
            with self.subTest(change=change):
                self.assertEqual(decide(where=context(**change)).outcome, 'manual')
        for change in ({'kind': 'authorized_pentest'}, {'kind': 'ctf'}, {'kind': 'bug_bounty'}, {'integrity': 'broken'}, {'revision': 4}, {'isolation': {}},
                       {'isolation': {'network_isolated': False}}):
            where = context()
            where['scope'] = {**where['scope'], 'engagement_profile': {**where['scope']['engagement_profile'], **change}}
            self.assertEqual(decide(where=where).outcome, 'manual')

    def test_external_programs_can_never_use_it(self):
        for extra in ({'mode': 'bug_bounty'}, {'program_policy': {}}, {'program_policy': None}, {'program_policy': {'state': 'active'}, 'mode': 'lab'}):
            where = context()
            where['scope'] = {**where['scope'], **extra}
            self.assertEqual(decide(where=where).reason, 'external_program_never_preauthorized')

    def test_missing_or_malformed_context_needs_a_person(self):
        for where in ({}, {'scope': None}, {'scope': []}, context(scope={}), context(scope={'engagement_profile': 'x'})):
            self.assertEqual(decide(where=where).outcome, 'manual')

    def test_time_window(self):
        for now, outcome in ((NOW - timedelta(minutes=6), 'manual'), (NOW + timedelta(hours=2), 'manual'), (NOW + timedelta(minutes=119), 'automatic'),
                             (NOW.replace(tzinfo=None), 'manual')):
            self.assertEqual(decide(now=now).outcome, outcome)


class GrantTests(unittest.TestCase):
    def test_limits_are_bounded_and_addresses_private(self):
        for bad in ({'expires_at': NOW + timedelta(hours=9)}, {'expires_at': NOW - timedelta(hours=1)}, {'max_requests': 501}, {'max_requests': 0},
                    {'max_requests_per_minute': 61}, {'min_interval_seconds': 0.1}, {'min_interval_seconds': float('nan')}, {'max_concurrency': 2},
                    {'methods': ('POST',)}, {'methods': ('HEAD',)}, {'kind': 'anything'}, {'extra': 1}, {'not_before': NOW.replace(tzinfo=None)},
                    {'excluded_paths': ('/a/../b',)}, {'excluded_paths': ('/%2e',)}, {'allowed_paths': ('relative',)}, {'allowed_paths': ()}, {'origins': ()},
                    {'origins': ({'scheme': 'http', 'host': '192.168.77.20', 'port': 8080},) * 2}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                grant(**bad)
        for host in ('FD00::5', 'fd00:0:0::5', '::ffff:10.0.0.5', '8.8.8.8', 'example.test', '0.0.0.0', '169.254.1.1', '224.0.0.1', '192.168.077.20', '3232255764', '::', 'localhost', '240.0.0.1', '1.1.1.1'):
            with self.subTest(host=host), self.assertRaises(ValidationError):
                grant(origins=({'scheme': 'http', 'host': host, 'port': 80},))
        for host in ('10.0.0.5', '172.16.0.9', '127.0.0.1', 'fd00::5', '::1'):
            grant(origins=({'scheme': 'http', 'host': host, 'port': 80},))

    def test_the_owner_sentence_changes_with_the_grant(self):
        sentences = {grant(**change).statement() for change in ({}, {'max_requests': 51}, {'excluded_paths': ()}, {'max_server_errors': 5},
                                                                {'origins': ({'scheme': 'http', 'host': '192.168.77.21', 'port': 8080},)})}
        self.assertEqual(len(sentences), 5)
        self.assertIn('192.168.77.20:8080', grant().statement())


class RequestTests(unittest.TestCase):
    def test_other_commands_keep_manual_approval(self):
        for command in (f'curl -I {ORIGIN}/a', f'curl -s -S -i -m 11 {ORIGIN}/a', f'curl -s -S -i -m 10 -X POST {ORIGIN}/a', f'curl -s -S -i -m 10 -d x=1 {ORIGIN}/a',
                        f"curl -s -S -i -m 10 -H 'Authorization: x' {ORIGIN}/a", f'curl -s -S -i -m 10 {ORIGIN}/a {ORIGIN}/b', f'curl -s -S -i -L -m 10 {ORIGIN}/a',
                        f'curl -s -S -i -m 10 {ORIGIN}/a ', f' curl -s -S -i -m 10 {ORIGIN}/a', f'curl  -s -S -i -m 10 {ORIGIN}/a', f'nmap -p 8080 192.168.77.20',
                        f'curl -s -S -i -m 10 {ORIGIN}/a; id', f'curl -s -S -i -m 10 {ORIGIN}/a\n', 'aria-tool x', '', f'curl -k -s -S -i -m 10 {ORIGIN}/a'):
            with self.subTest(command=command):
                self.assertEqual(decide(command=command).outcome, 'manual')

    def test_only_the_granted_origin(self):
        for url in ('http://192.168.77.21:8080/a', 'http://192.168.77.20:8081/a', 'https://192.168.77.20:8080/a', 'http://192.168.77.20/a', ORIGIN,
                    'http://user@192.168.77.20:8080/a', 'http://192.168.77.20:8080@198.51.100.1/a', 'http://192.168.77.20.evil.test:8080/a',
                    'http://3232255764:8080/a', 'http://0xC0.0xA8.0x4D.0x14:8080/a', 'http://[::ffff:192.168.77.20]:8080/a', 'HTTP://192.168.77.20:8080/a',
                    'http://192.168.77.20:08080/a', ORIGIN + '/a#x'):
            with self.subTest(url=url):
                self.assertNotEqual(decide(url).outcome, 'automatic')

    def test_paths_and_exclusions(self):
        for path in ('/private', '/private/', '/private/x', '/PRIVATE/x', '/Private'):
            self.assertEqual(decide(ORIGIN + path).reason, 'path_excluded')
        self.assertTrue(decide(ORIGIN + '/privateer').automatic)
        for path in ('/a/../private', '/%70rivate', '/a//b', '/a/./b', "/a'b", '/a b', '/a;b', '/a\\b', '/a\tb', '/pri\tvate', '/a\nb', '/a\rb', '/x?a=1&b=2',
                     '/x?a', '/x?a=%31', '/x?a=1?b=2', '/é', '/a\u200bb', '/a\x00b'):
            self.assertNotEqual(decide(ORIGIN + path).outcome, 'automatic')
        only = grant(allowed_paths=('/app',))
        self.assertEqual([decide(ORIGIN + path, on=only).outcome for path in ('/app', '/app/x', '/apps', '/')], ['automatic', 'automatic', 'manual', 'manual'])

    def test_links_that_may_change_state_keep_manual_approval(self):
        for path in ('/logout', '/users/5/delete', '/x?action=delete', '/cart/add?id=1'):
            self.assertEqual(decide(ORIGIN + path).reason, 'possible_state_change')

    def test_no_mutation_of_a_covered_command_is_covered_unless_it_is_itself_exact(self):
        rng, base = random.Random(7), command_for(ORIGIN + '/a')
        alphabet = "abz019/.:?=&-_~%'\"\\ ;|$@#[]{}()<>\t\n"
        for _ in range(20_000):
            text, position = list(base), rng.randrange(len(base))
            action = rng.random()
            if action < .4:
                text[position] = rng.choice(alphabet)
            elif action < .7:
                text.insert(position, rng.choice(alphabet))
            else:
                del text[position]
            mutated = ''.join(text)
            if decide(command=mutated).automatic:
                url = request_of(mutated)
                self.assertTrue(url.startswith(ORIGIN + '/') and mutated == command_for(url) or mutated in {command_for(url, 'repeat'), command_for(url, 'control')}, mutated)


class LimitTests(unittest.TestCase):
    def test_pacing_rate_and_concurrency_wait(self):
        self.assertEqual(decide(uses=[use(0.4)]).reason, 'pacing')
        self.assertAlmostEqual(decide(uses=[use(0.4)]).wait_seconds, 0.6)
        self.assertTrue(decide(uses=[use(1.0)]).automatic)
        crowded = [use(2 + n * 2) for n in range(20)]
        self.assertEqual(decide(uses=crowded).reason, 'rate_limit')
        self.assertTrue(decide(uses=crowded[:-1]).automatic)
        self.assertEqual(decide(uses=[use(30, 'active', None)]).reason, 'concurrency_limit')

    def test_stop_conditions_end_the_grant_for_good(self):
        for uses, reason in (([use(300, status=429)], 'target_asked_to_slow_down'), ([use(300, status=503)], 'target_asked_to_slow_down'),
                             ([use(300 - n, 'failed', None) for n in range(3)], 'consecutive_failures'),
                             ([use(300 - n * 10, status=500 if n % 2 else 200) for n in range(8)], 'server_errors'),
                             ([use(3000 - n * 30) for n in range(50)], 'request_limit')):
            with self.subTest(reason=reason):
                decision = decide(uses=uses)
                self.assertEqual((decision.outcome, decision.reason), ('stopped', reason))
                # Later success, or a different order in the journal, does not reopen it.
                later = [*uses, use(60), use(30)] if reason != 'request_limit' else uses
                for order in itertools.islice(itertools.permutations(later), 4):
                    self.assertEqual(decide(uses=order).outcome, 'stopped')

    def test_isolated_failures_do_not_stop(self):
        mixed = [use(300 - n * 10, 'failed' if n % 2 else 'succeeded', None if n % 2 else 200) for n in range(20)]
        self.assertIsNone(stop_condition(grant(), mixed))

    def test_a_journal_from_the_future_needs_a_person(self):
        self.assertEqual(decide(uses=[use(-120)]).reason, 'inconsistent_journal')
        self.assertEqual(decide(uses=[Use(float('nan'), 'succeeded', 200)]).outcome, 'manual')


class WiringTests(unittest.TestCase):
    def test_the_execution_gate_does_not_use_it(self):
        root = Path(__file__).resolve().parents[1]
        for name in ('memory/execution_authorization.py', 'agents/autonomous_engine.py', 'memory/worker_jobs.py', 'api/routers/pentest.py'):
            self.assertNotIn('preauthorization', (root / name).read_text())


if __name__ == '__main__':
    unittest.main()
