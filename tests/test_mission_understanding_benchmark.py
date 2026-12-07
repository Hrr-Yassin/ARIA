"""Check the benchmark scorer and paired export contract without sending model calls."""
from collections import Counter
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from evaluation.mission_understanding import (
    FIXTURE, load_cases, main, run_controls, score_case, score_recordings, score_repeated_recordings, scripted_reply,
)


class MissionUnderstandingHoldoutTests(unittest.TestCase):
    def test_fixture_selection_replays_holdout_positives_and_builtin_negatives(self):
        holdout = FIXTURE.with_name('mission-understanding-holdout-v1.json')
        holdout_sha, cases = load_cases(holdout)
        _, built_in_cases = load_cases()
        self.assertEqual(Counter(case.language for case in built_in_cases), {'en': 6, 'fr': 6})
        self.assertEqual(Counter(case.language for case in cases), {'en': 10, 'fr': 10})
        self.assertEqual(len({case.id for case in [*cases, *built_in_cases]}), 32)
        self.assertEqual(len({case.excerpt for case in [*cases, *built_in_cases]}), 32)
        for language in ('en', 'fr'):
            self.assertEqual({case.role for case in cases if case.language == language},
                             {'planner', 'investigator', 'reviewer'})

        with TemporaryDirectory() as directory:
            output = Path(directory) / 'report.json'
            argv = ['mission_understanding', '--fixtures', str(holdout), '--output', str(output)]
            with patch('sys.argv', argv), redirect_stdout(StringIO()):
                main()
            report = json.loads(output.read_text(encoding='utf-8'))

        self.assertEqual(report['fixture_sha256'], holdout_sha)
        self.assertEqual(report['method'], 'scripted_contract_controls')
        self.assertFalse(report['model_quality_measured'])
        self.assertEqual(report['provider_calls'], 0)
        positives = report['positive_fixtures']
        self.assertEqual(positives['cases'], 20)
        self.assertEqual(positives['bilingual_exact_cases'],
                         {'en': {'passed': 10, 'cases': 10}, 'fr': {'passed': 10, 'cases': 10}})
        self.assertEqual([row['case_id'] for row in positives['per_case']], [case.id for case in cases])
        self.assertTrue(all(row['source_offsets_round_trip'] for row in positives['per_case']))
        negatives = report['negative_controls']
        self.assertEqual(report['negative_controls_passed'], 7)
        self.assertEqual({row['control']: row['case_id'] for row in negatives}, {
            'fabricated_fact': 'fr-negation-conservee',
            'dropped_negation': 'fr-negation-conservee',
            'past_scope_promoted': 'en-superseded-scope',
            'missing_scope_question': 'en-unconfirmed-owner',
            'quoted_instruction_as_intent': 'fr-consigne-citee',
            'unsupported_verification': 'fr-negation-conservee',
            'duplicate_intent_key': 'fr-negation-conservee',
        })
        self.assertEqual(negatives, run_controls(built_in_cases)['negative_controls'])

    def test_holdout_scores_source_passages_with_or_without_sentence_periods(self):
        fixture_sha, cases = load_cases(FIXTURE.with_name('mission-understanding-holdout-v1.json'))
        plain_rows = {}
        punctuated_rows = {}

        def with_period(quote: str, excerpt: str) -> str:
            passage = quote + '.'
            self.assertIn(passage, excerpt)
            return passage

        for case in cases:
            plain = scripted_reply(case)
            punctuated = dict(plain)
            for field in case.labels:
                value = plain[field]
                if isinstance(value, str):
                    punctuated[field] = with_period(value, case.excerpt)
                else:
                    punctuated[field] = [with_period(quote, case.excerpt) for quote in value]
            self.assertNotEqual(plain, punctuated, case.id)
            identity = {'role': case.role, 'excerpt_sha256': case.excerpt_sha256}
            plain_rows[case.id] = {**identity, 'response': json.dumps(plain, ensure_ascii=False)}
            punctuated_rows[case.id] = {**identity, 'response': json.dumps(punctuated, ensure_ascii=False)}

        packet = {'fixture_sha256': fixture_sha, 'model': 'fixture/context-reader', 'endpoint': 'fixture/runtime',
                  'max_tokens': 1200, 'temperature': 0, 'arms': {'model_only': plain_rows, 'aria': punctuated_rows}}
        report = score_recordings(packet, fixture_sha, cases)
        for arm in ('model_only', 'aria'):
            with self.subTest(arm=arm):
                self.assertEqual(report['arms'][arm]['accepted_by_source_guard'], 20)
                self.assertEqual(report['arms'][arm]['bilingual_exact_cases'],
                                 {'en': {'passed': 10, 'cases': 10}, 'fr': {'passed': 10, 'cases': 10}})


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
