import copy
import unittest

from pydantic import ValidationError

from orchestrator.execution_policy import PolicyError
from orchestrator.program_scope import ExecutionRules, validate_program_command
from tests.program_fixtures import policy_fixture


def rules(**changes):
    base = copy.deepcopy(policy_fixture()[2]['program_policy']['rules'])
    base['assets'] = [{'host': '*.example.test', 'path': '/', 'ports': [80, 443], 'schemes': ['http', 'https'],
                       'source_rule': 0}]
    base['exclusions'] = [{'host': 'app.example.test', 'path': '/admin', 'ports': [80, 443],
                           'schemes': ['http', 'https'], 'source_rule': 0}]
    base.update(changes)
    return base


def scope(value):
    return {'program_policy': {'state': 'active', 'rules': value}}


def allowed(value, url):
    try:
        validate_program_command(f'curl -I {url}', scope(value))
        return True
    except PolicyError:
        return False


class ExclusionsLeaveNoVariantReachable(unittest.TestCase):
    def test_a_complete_exclusion_blocks_every_scheme_and_port_variant(self):
        value = rules()
        for url in ('https://app.example.test/admin', 'http://app.example.test/admin',
                    'http://app.example.test:80/admin/users', 'https://app.example.test:443/admin/users'):
            with self.subTest(url):
                self.assertFalse(allowed(value, url))
        for url in ('https://app.example.test/', 'http://app.example.test/administrator',
                    'https://other.example.test/admin'):
            with self.subTest(url):
                self.assertTrue(allowed(value, url))

    def test_a_partial_exclusion_is_rejected_at_review_time(self):
        partial = rules(exclusions=[{'host': 'app.example.test', 'path': '/admin', 'ports': [443],
                                     'schemes': ['https'], 'source_rule': 0}])
        with self.assertRaises(ValidationError):
            ExecutionRules.model_validate(partial)

    def test_a_stored_policy_with_the_gap_fails_closed_for_every_command(self):
        # The reproduced hole: https:443 excluded, http://app.example.test/admin was still allowed.
        partial = rules(exclusions=[{'host': 'app.example.test', 'path': '/admin', 'ports': [443],
                                     'schemes': ['https'], 'source_rule': 0}])
        for url in ('http://app.example.test/admin', 'https://app.example.test/admin', 'https://app.example.test/'):
            with self.subTest(url):
                self.assertFalse(allowed(partial, url))

    def test_overlap_is_found_through_wildcards_and_nested_paths(self):
        narrow = {'ports': [443], 'schemes': ['https'], 'source_rule': 0}
        for exclusion in ({'host': 'app.example.test', 'path': '/admin', **narrow},
                          {'host': '*.example.test', 'path': '/admin', **narrow},
                          {'host': '*.sub.example.test', 'path': '/', **narrow},
                          {'host': 'app.example.test', 'path': '/', **narrow}):
            with self.subTest(exclusion['host'], path=exclusion['path']), self.assertRaises(ValidationError):
                ExecutionRules.model_validate(rules(exclusions=[exclusion]))
        with self.assertRaises(ValidationError):
            ExecutionRules.model_validate(rules(third_party_exclusions=[
                {'host': 'app.example.test', 'path': '/admin', **narrow}], exclusions=[]))

    def test_exclusions_that_do_not_touch_an_asset_remain_valid(self):
        asset = [{'host': 'app.example.test', 'path': '/api', 'ports': [443], 'schemes': ['https'], 'source_rule': 0}]
        for exclusion in ({'host': 'app.example.test', 'path': '/api/private', 'ports': [443], 'schemes': ['https']},
                          {'host': 'app.example.test', 'path': '/', 'ports': [8443], 'schemes': ['https']},
                          {'host': 'app.example.test', 'path': '/other', 'ports': [80], 'schemes': ['http']},
                          {'host': 'admin.example.test', 'path': '/', 'ports': [443], 'schemes': ['https']}):
            with self.subTest(exclusion):
                ExecutionRules.model_validate(rules(assets=asset, exclusions=[{**exclusion, 'source_rule': 0}]))


if __name__ == '__main__':
    unittest.main()
