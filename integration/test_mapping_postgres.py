"""Web-mapping acceptance on a fresh disposable PostgreSQL and the real worker service (opt-in)."""
import json
import os
import subprocess
import sys
import unittest

ENABLED = os.environ.get('ARIA_INTEGRATION') == '1'


@unittest.skipUnless(ENABLED, 'requires rootless Podman and the cached postgres:16.6 image')
class MappingPostgres(unittest.TestCase):
    def test_mapping_survives_killed_processes_without_repeating_requests(self):
        run = subprocess.run([sys.executable, '-m', 'integration.mapping_postgres'], capture_output=True, text=True, timeout=900)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        with open('.local-lab/mapping-postgres/result.json') as handle:
            check(self, json.load(handle))


def check(case, result):
    reference = result['whole']['runs'][-1]
    case.assertEqual(reference['run_state'], 'completed')
    for kill in ('kill_pending', 'kill_inflight', 'kill_campaign'):
        case.assertEqual(result[kill]['returncode'], -9)
    # Interrupted and chained maps are the same as the uninterrupted one.
    for other in (result['restored']['runs'][-1], result['campaign']['run']):
        case.assertEqual((other['run_state'], other['known'], other['pending']), ('completed', reference['known'], 0))
    # An unknown outcome is refused, sends nothing, and only that request may be asked again later.
    case.assertEqual(result['uncertain']['restore']['status'], 'rejected')
    case.assertEqual(result['uncertain']['requests_sent_by_restore'], 0)
    case.assertEqual(result['new_run']['runs'][-1]['run_state'], 'completed')
    case.assertEqual({key: value['repeated'] for key, value in result['targets'].items()},
                     {'whole': [], 'killed': [], 'inflight': ['/s3x'], 'campaign': [], 'bounty': [],
                      # Each confirmed candidate was asked for exactly once more, on its own approval.
                      'issues': ['/admin/jobs', '/api/v1/customers/5', '/err']})
    case.assertEqual((result['campaign']['state'], result['campaign']['calls']), ('completed', 0))
    case.assertLess(result['campaign']['runs_completed'], result['campaign']['max_runs'])
    # Bug Bounty: paced, excluded paths untouched, and a server error ends the engagement's requests.
    case.assertGreaterEqual(result['bounty']['smallest_interval_s'], 1)
    case.assertEqual(result['bounty']['paths'][-1], '/boom')
    case.assertEqual(result['bounty_again']['requests_sent'], 0)
    for key, value in result['targets'].items():
        case.assertEqual((value['methods'], value['forbidden']), (['GET'], []), key)
    # Candidates: persisted once, unverified, stable across runs, and free of private response values.
    expected = [['anonymous_data_access', '/api/v1/customers/{id}'], ['administrative_interface', '/admin/jobs'],
                ['error_disclosure', '/err'], ['state_change_over_get', '/orders/{id}/cancel']]
    last = result['issues']['runs'][-1]
    case.assertEqual((last['run_state'], sorted(last['candidates'])), ('completed', sorted(expected)))
    case.assertEqual((last['candidate_record']['status'], last['candidate_record']['recorded']), ('recorded', 4))
    outcomes = {category: status for category, status in last['confirmations']}
    case.assertEqual(outcomes, {'anonymous_data_access': 'reproduced_with_control', 'administrative_interface': 'reproduced_with_control',
                                'error_disclosure': 'reproduced', 'state_change_over_get': 'not_applicable'})
    first, again = result['issues_audit'], result['issues_audit_again']
    case.assertEqual(len(first['research']), 4)
    case.assertEqual({(row[1], row[4]) for row in first['research']}, {('HYPOTHESIZED', None)})
    case.assertTrue(all('unverified' in row[0] and row[3] for row in first['research']))
    case.assertEqual((again['research'], result['issues_again']['requests_sent']), (first['research'], 0))
    case.assertEqual((again['findings'], again['private_value_copies']), (0, {}))
    case.assertGreater(again['tables_scanned'], 5)
    case.assertIn('HTTP 500 html', first['reasoning_facts'])
    case.assertIn('HTTP 404 html', first['reasoning_facts'])  # control receipts are facts too
    cited = {row[0].split(' at ')[-1].split(';')[0]: row[3] for row in first['research']}
    case.assertEqual(max(cited.values()), 3)
    case.assertEqual(first['reasoning_hypotheses'], 0)
    for key, audit in result['audit'].items():
        for name in ('every_job_has_one_consumed_authorization', 'every_consumed_command_was_human_approved', 'commands_unique'):
            case.assertTrue(audit[name], (key, name))


if __name__ == '__main__':
    unittest.main()
