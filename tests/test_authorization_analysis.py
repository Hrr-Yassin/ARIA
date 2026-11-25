import base64
import copy
import json
import unittest

from fastapi import HTTPException

from memory.application_map import AuthorizationReview, authorization_review, seal, unseal
from tests.test_authorization_review import fixture

ALICE = {'id': 1001, 'customer': 'alice.martin@example.test', 'ship_to': '14 Birch Lane, Springfield'}
BOB = {'id': 2002, 'customer': 'bob.keller@example.test', 'ship_to': '9 Quarry Road, Shelbyville'}


def encoded(value: bytes) -> str:
    return base64.b64encode(value).decode()


def response(obj, status=200) -> bytes:
    body = json.dumps(obj).encode() if not isinstance(obj, bytes) else obj
    return (f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n'
            ).encode() + body


def capture(identity, evidence, route, obj, status=200, method='GET'):
    url = f'https://lab.test{route}'
    return {'identity_id': identity, 'evidence_id': evidence, 'method': method, 'origin': 'https://lab.test',
            'route': route, 'expired': False,
            'original': {'url': url,
                         'request_b64': encoded(f'{method} {route} HTTP/1.1\r\nHost: lab.test\r\n\r\n'.encode()),
                         'response_b64': encoded(response(obj, status))}}


def build():
    state = fixture()
    state['identities']['anon'] = {'active': True, 'researcher_controlled': True, 'credentials': {}}
    state['captures'].update({
        'c1': capture('a', 'e1', '/item', {**ALICE, 'request_id': 'r1'}),
        'c2': capture('b', 'e2', '/item', {**ALICE, 'request_id': 'r2'}),
        'c3': capture('anon', 'e3', '/item', {'error': 'authentication required'}, 401),
        'c4': capture('b', 'e4', '/missing', {'error': 'not found'}, 404),
        'c5': capture('b', 'e5', '/mine', {**BOB, 'request_id': 'r5'})})
    return state


def review(**extra):
    return AuthorizationReview(object_id='o', owner_capture_id='c1', other_capture_id='c2', operation='read', **extra)


FULL = {'anonymous_capture_id': 'c3', 'negative_capture_id': 'c4', 'requester_control_capture_id': 'c5'}


class AnalysisInReview(unittest.TestCase):
    def test_existing_contract_is_preserved_and_analysis_is_added(self):
        result = authorization_review(build(), review())
        self.assertEqual(result['status'], 'observation')
        self.assertEqual(len(result['limitations']), 2)
        self.assertIn('do not establish', result['limitations'][1])
        self.assertIn('comparison', result)
        analysis = result['analysis']
        self.assertEqual((analysis['classification'], analysis['evidence_strength']),
                         ('violation_candidate', 'weak'))
        self.assertEqual(analysis['control_evidence_ids'], {})

    def test_controls_raise_strength_and_are_cited(self):
        analysis = authorization_review(build(), review(**FULL))['analysis']
        self.assertEqual((analysis['classification'], analysis['evidence_strength']),
                         ('violation_candidate', 'strong'))
        self.assertEqual(analysis['control_evidence_ids'],
                         {'anonymous': 'e3', 'negative': 'e4', 'requester_control': 'e5'})
        self.assertEqual(analysis['needs'], [])

    def test_output_never_contains_response_values(self):
        text = json.dumps(authorization_review(build(), review(**FULL)))
        for secret in ('alice.martin', 'bob.keller', 'Birch Lane'):
            self.assertNotIn(secret, text)

    def test_expected_allow_is_never_a_candidate(self):
        state = build()
        state['permissions']['p']['expected'] = 'allow'
        analysis = authorization_review(state, review())['analysis']
        self.assertFalse(analysis['candidate'])
        self.assertEqual(analysis['classification'], 'consistent_with_expectation')

    def test_head_review_is_status_only(self):
        state = build()
        for ref, identity, evidence in (('c1', 'a', 'e1'), ('c2', 'b', 'e2')):
            state['captures'][ref] = capture(identity, evidence, '/item', b'', 200, 'HEAD')
        analysis = authorization_review(state, review())['analysis']
        self.assertEqual((analysis['classification'], analysis['candidate']), ('inconclusive', False))

    def test_recompute_after_seal_round_trip_is_identical(self):
        state = build()
        before = authorization_review(state, review(**FULL))
        restored = unseal(seal(copy.deepcopy(state)))
        self.assertEqual(authorization_review(restored, review(**FULL)), before)


class ControlCustody(unittest.TestCase):
    def rejected(self, mutate, status, **extra):
        state = build()
        mutate(state)
        with self.assertRaises(HTTPException) as error:
            authorization_review(state, review(**(extra or FULL)))
        self.assertEqual(error.exception.status_code, status)

    def test_controls_must_belong_to_the_engagement(self):
        self.rejected(lambda s: None, 422, anonymous_capture_id='missing')
        self.rejected(lambda s: None, 422, negative_capture_id='missing')
        self.rejected(lambda s: None, 422, requester_control_capture_id='missing')

    def test_anonymous_control_must_be_credential_free_and_the_same_resource(self):
        self.rejected(lambda s: s['identities']['anon'].update(credentials={'authorization': 'Bearer x'}), 409)
        self.rejected(lambda s: s['captures']['c3'].update(identity_id='a'), 409)
        self.rejected(lambda s: s['captures']['c3'].update(route='/other'), 409)
        self.rejected(lambda s: s['identities']['anon'].update(researcher_controlled=False), 409)

    def test_negative_and_own_controls_must_be_a_different_resource_for_the_other_identity(self):
        self.rejected(lambda s: s['captures']['c4'].update(identity_id='a'), 409)
        self.rejected(lambda s: s['captures']['c4'].update(route='/item'), 409)
        self.rejected(lambda s: s['captures']['c5'].update(identity_id='anon'), 409)
        self.rejected(lambda s: s['captures']['c5'].update(route='/item'), 409)

    def test_controls_must_match_method_and_origin_and_stay_bodyless_without_a_query(self):
        self.rejected(lambda s: s['captures']['c4'].update(method='HEAD'), 409)
        self.rejected(lambda s: s['captures']['c4'].update(origin='https://elsewhere.test'), 409)

        def query(s):
            s['captures']['c4']['original']['url'] += '?id=1'
        self.rejected(query, 409)

        def body(s):
            raw = b'GET /missing HTTP/1.1\r\nHost: lab.test\r\nContent-Length: 2\r\n\r\nhi'
            s['captures']['c4']['original']['request_b64'] = encoded(raw)
        self.rejected(body, 409)

    def test_expired_or_unavailable_controls_fail_closed(self):
        self.rejected(lambda s: s['captures']['c5'].update(expired=True), 410)
        self.rejected(lambda s: s['captures']['c5']['original'].update(response_b64='!!not-base64!!'), 409)
        self.rejected(lambda s: s['captures']['c5']['original'].update(response_b64=encoded(b'not http')), 409)


if __name__ == '__main__':
    unittest.main()
