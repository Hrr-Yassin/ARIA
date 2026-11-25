import unittest

from evaluation.blinded_evidence import Review, deterministic_baseline, export_packet, load_corpus, score
from evaluation.competence import digest


class BlindedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.corpus = load_corpus()
        self.packet = export_packet(self.corpus)

    def submission(self, reviewer, *, negative='rejected', round_number=1, kind='scorer_fixture',
                   packet_sha256=None, blind=True):
        decisions = [
            ('C01', 'inconclusive', ['E1'], []),
            ('C02', 'supported', ['E1'], []),
            ('C04', 'rejected', ['E1', 'E2'], [['E2', 'E1']]),
            ('C05', negative, ['E1'], []),
        ]
        return Review.model_validate({
            'schema_version': 'aria.blinded-evidence.review.v1',
            'packet_sha256': packet_sha256 or self.packet['packet_sha256'],
            'reviewer_id': reviewer,
            'kind': kind,
            'round': round_number,
            'blind_attestation': blind,
            'decisions': [{'case_id': case, 'disposition': label, 'evidence_sufficient': label != 'inconclusive',
                           'confidence': 75, 'citations': references, 'conflicts': conflicts,
                           'rationale': 'Fixture for the scoring contract.'}
                          for case, label, references, conflicts in decisions],
        })

    def test_packet_exports_only_blind_inputs_and_has_stable_identity(self):
        body = {key: value for key, value in self.packet.items() if key != 'packet_sha256'}
        self.assertEqual(self.packet['packet_sha256'], digest(body))
        self.assertEqual(self.packet, export_packet(self.corpus))
        self.assertEqual(len(body['cases']), 9)
        for case in body['cases']:
            self.assertEqual(set(case), {'id', 'claim', 'observations'})
            self.assertTrue(all(set(row) == {'id', 'text'} for row in case['observations']))
        self.assertEqual(len(score(self.corpus, [])['design_categories']), 7)

    def test_calculates_metrics_and_keeps_fixture_assessments_separate(self):
        reviews = [self.submission('fixture-a', negative='supported'), self.submission('fixture-a', round_number=2),
                   self.submission('fixture-b')]
        result = score(self.corpus, reviews)
        self.assertEqual(result['independent_assessments']['reviewers'], 0)
        self.assertEqual(result['independent_assessments']['inter_reviewer'], [])
        cohort = result['scorer_fixtures']
        first = cohort['rounds'][0]
        self.assertEqual((first['coverage']['denominator'], first['coverage']['numerator']), (9, 4))
        self.assertEqual(first['false_positive_rate']['rate'], 0.5)
        self.assertEqual(first['evidence_sufficiency_accuracy']['rate'], 1)
        self.assertEqual(first['contradiction_handling']['rate'], 1)
        self.assertEqual(first['confidence_calibration']['brier_correctness'], 0.1875)
        self.assertEqual(cohort['repeatability'][0]['agreement']['rate'], 0.75)
        self.assertEqual(cohort['inter_reviewer'][0]['cohens_kappa'], 0.636364)
        self.assertNotIn('C05', cohort['unanimous_first_round'])
        self.assertEqual(cohort['unanimous_first_round']['C01'], 'inconclusive')

    def test_requires_the_bound_packet_and_attestation_and_rejects_duplicate_rounds(self):
        legitimate = self.submission('fixture')
        for reviews in ([legitimate, legitimate], [self.submission('fixture', packet_sha256='0' * 64)],
                        [self.submission('fixture', kind='independent_human', blind=False)]):
            with self.subTest(count=len(reviews)), self.assertRaises(ValueError):
                score(self.corpus, reviews)

    def test_invalid_citations_and_conflicts_cannot_be_scored(self):
        for citations, conflicts in ((['E9'], []), (['E1'], [['E1', 'E2']]), (['E1', 'E2'], [['E1', 'E1']])):
            payload = self.submission('fixture').model_dump()
            payload['decisions'][2].update(citations=citations, conflicts=conflicts)
            with self.subTest(conflicts=conflicts), self.assertRaises(ValueError):
                score(self.corpus, [Review.model_validate(payload)])

    def test_abstention_and_false_negative_have_separate_denominators(self):
        payload = self.submission('fixture').model_dump()
        payload['decisions'][1].update(disposition='inconclusive', evidence_sufficient=False)
        first = score(self.corpus, [Review.model_validate(payload)])['scorer_fixtures']['rounds'][0]
        self.assertEqual(first['false_negative_rate']['rate'], 0)
        self.assertEqual(first['positive_abstention_rate']['rate'], 1)
        self.assertEqual(first['appropriate_abstention_rate']['rate'], 1)
        payload['decisions'][1].update(disposition='rejected', evidence_sufficient=True)
        second = score(self.corpus, [Review.model_validate(payload)])['scorer_fixtures']['rounds'][0]
        self.assertEqual(second['false_negative_rate']['rate'], 1)
        self.assertEqual(second['positive_abstention_rate']['rate'], 0)

    def test_deterministic_baseline_does_not_adjudicate_claims_from_status_metadata(self):
        sample = {'scope': 'fixture', 'endpoint_key': 'sample', 'method': 'GET',
                  'request_key': 'same', 'observed_at': '2026-01-01T00:00:00+00:00'}
        self.corpus['cases'][0]['comparison_inputs'] = [
            {**sample, 'status': 200, 'evidence_id': 'E1'}, {**sample, 'status': 403, 'evidence_id': 'E2'}]
        baseline = deterministic_baseline(export_packet(self.corpus))
        self.assertEqual(baseline['outcomes'], {'candidate': 1, 'incomparable': 8})
        self.assertEqual(baseline['claim_coverage']['numerator'], 0)
        self.assertEqual(baseline['cases'][0]['evidence_references'], ['E1', 'E2'])


class SingleSavedReviewPilotTests(unittest.TestCase):
    def test_pilot_uses_one_blinded_frozen_case_and_keeps_the_reference_separate(self):
        from integration.saved_review_acceptance import CORPUS, CORPUS_SHA256, MAX_CALLS, pilot_case

        corpus = load_corpus(CORPUS, CORPUS_SHA256)
        case, provenance, reference = pilot_case(corpus, export_packet(corpus))
        self.assertEqual((len(corpus['cases']), case['id'], MAX_CALLS), (17, 'C12', 1))
        self.assertEqual(set(case), {'id', 'claim', 'observations'})
        self.assertEqual(set(provenance), {row['id'] for row in case['observations']})
        self.assertTrue(set(reference['citations']) <= set(provenance))

    def test_specialist_score_keeps_mismatches_and_rejects_wrong_or_duplicate_references(self):
        from integration.saved_review_acceptance import PilotStop, score_specialist

        reference = {'disposition': 'rejected', 'citations': ['E1', 'E2']}
        mapping = {'E1': 'known-ledger-1', 'E2': 'known-ledger-2'}
        conclusion = {'verified': False, 'disposition': 'rejected', 'evidence_references': list(mapping.values())}
        result = score_specialist(reference, conclusion, mapping)
        self.assertTrue(result['disposition_match'] and result['required_citations_present'])
        self.assertFalse(score_specialist(reference, {**conclusion, 'disposition': 'inconclusive'}, mapping)['disposition_match'])
        for cited in (['E1', 'E2'], ['known-ledger-1', 'known-ledger-1'], ['known-ledger-1', 'unknown']):
            with self.subTest(cited=cited), self.assertRaises(PilotStop):
                score_specialist(reference, {**conclusion, 'evidence_references': cited}, mapping)

    def test_pilot_reservation_caps_cost_independently_of_engagement_headroom_and_tariff(self):
        from integration.saved_review_acceptance import within_pilot_reservation

        self.assertTrue(within_pilot_reservation(11_600, 338))
        self.assertFalse(within_pilot_reservation(11_600, 339))
        self.assertFalse(within_pilot_reservation(11_601, 338))
