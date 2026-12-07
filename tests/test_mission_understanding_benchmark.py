"""Check the benchmark scorer and paired export contract without sending model calls."""
from copy import deepcopy
import json
import unittest

from evaluation.mission_understanding import (
    load_cases, run_controls, score_case, score_recordings, score_repeated_recordings, scripted_reply,
)


class MissionUnderstandingBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.sha, self.cases = load_cases()

    def test_bilingual_controls_distinguish_grounding_from_classification(self):
        report = run_controls(self.cases)
        self.assertEqual(report['positive_fixtures']['bilingual_exact_cases'],
                         {'en': {'passed': 6, 'cases': 6}, 'fr': {'passed': 6, 'cases': 6}})
        self.assertEqual(report['negative_controls_passed'], len(report['negative_controls']))
        controls = {row['control']: row for row in report['negative_controls']}
        self.assertTrue(controls['dropped_negation']['source_guard_accepted'])
        self.assertFalse(controls['dropped_negation']['exact_case'])
        self.assertFalse(controls['fabricated_fact']['source_guard_accepted'])
        self.assertTrue(controls['missing_scope_question']['authorization_required'])
        self.assertFalse(controls['missing_scope_question']['scope_ambiguity_correct'])
        self.assertFalse(report['model_quality_measured'])

    def test_distinct_alternatives_for_one_label_only_earn_one_credit(self):
        case = self.cases[0]
        alternatives, = case.labels['success_criteria']
        reply = {**scripted_reply(case), 'success_criteria': alternatives}
        score = score_case(case, json.dumps(reply))
        self.assertEqual(score['fields']['success_criteria'], {'matched': 1, 'missing': 0, 'unexpected': 1})
        self.assertFalse(score['exact_case'])

    def test_pairing_checks_excerpts_and_counts_unavailable_responses(self):
        def responses():
            return {case.id: {'role': case.role, 'excerpt_sha256': case.excerpt_sha256,
                              'response': json.dumps(scripted_reply(case), ensure_ascii=False)}
                    for case in self.cases}

        data = {'fixture_sha256': self.sha, 'model': 'fixture/context-reader', 'endpoint': 'fixture/runtime',
                'max_tokens': 1200, 'temperature': 0,
                'arms': {'model_only': responses(), 'aria': responses()}}
        case_id = self.cases[0].id
        data['arms']['model_only'][case_id]['response'] = None
        result = score_recordings(data, self.sha, self.cases)
        self.assertEqual(result['exact_case_delta'], 1)
        self.assertEqual(result['arms']['model_only']['unavailable_responses'], 1)
        self.assertEqual(result['arms']['model_only']['cases'], len(self.cases))
        self.assertFalse(result['provenance_independently_verified'])
        repeat = deepcopy(data)
        repeat['arms']['aria'][case_id]['response'] = None
        repeated = score_repeated_recordings([data, repeat], self.sha, self.cases)
        self.assertEqual(repeated['arms']['aria']['exact_cases_by_run'], [12, 11])
        self.assertEqual(repeated['arms']['aria']['matched_some_runs'], [case_id])
        self.assertEqual(repeated['arms']['model_only']['matched_no_runs'], [case_id])
        repeat['temperature'] = 0.1
        with self.assertRaisesRegex(ValueError, 'same model, endpoint and decoding settings'):
            score_repeated_recordings([data, repeat], self.sha, self.cases)
        data['arms']['aria'][case_id]['excerpt_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'mismatched input identity'):
            score_recordings(data, self.sha, self.cases)
