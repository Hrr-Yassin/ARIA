"""Review list bounds are consistent, so a well-formed review is not rejected over one extra note."""
import json

from pydantic import ValidationError

from agents.autonomous_engine import REVIEW_INSTRUCTION
from agents.orchestrator_agent import InvestigationReview
from tests.support import OfflineCase


def review(notes):
    return json.dumps({'observations': ['HTTP 200 on port 80'], 'limitations': ['One request only'],
                       'hypotheses': [{'description': 'The service may be a default Apache page (unverified)',
                                       'evidence_job_ids': ['job-1'], 'follow_up': 'none',
                                       'validation_criterion': 'A second request returns the same title',
                                       'missing_information': notes}]})


class ReviewListBounds(OfflineCase):
    def test_hypothesis_missing_information_matches_the_review_level_bound(self):
        InvestigationReview.model_validate_json(review(['server version', 'virtual hosts', 'TLS status']))
        with self.assertRaises(ValidationError):
            InvestigationReview.model_validate_json(review(['a', 'b', 'c', 'd']))
        hypothesis = InvestigationReview.model_json_schema()['$defs']['EvidenceHypothesis']['properties']
        self.assertEqual(hypothesis['missing_information']['maxItems'], 3)
        self.assertIn('missing_information items', REVIEW_INSTRUCTION)
