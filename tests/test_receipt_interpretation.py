"""Mapping interpreter regressions: signals, decoys, privacy, provenance and recording. Offline."""
import json
import time
import unittest
import uuid
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from agents.autonomous_engine import AutonomousEngine, SessionRunState
from memory.research import ResearchStore, research_store
from orchestrator.investigation_frontier import Frontier, Response, parse_response
from orchestrator.reasoning import ProposedHypothesis, empty_state, supervise
from orchestrator.receipt_interpretation import TEXT, _signals, interpret, personal_records
from tests.test_web_mapping import HOST, ORIGIN, OWNER, SID, MappingCase, html

PRIVATE_KEY = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----'


def reply(body, status=200, kind='text/html', **headers):
    return Response(status, {'content-type': [kind], **{k.replace('_', '-'): [v] for k, v in headers.items()}}, body)


def data(value, status=200, **headers):
    return reply(json.dumps(value), status, 'application/json', **headers)


def found(*receipts):
    frontier = Frontier([ORIGIN + '/'])
    for index, (path, response) in enumerate(receipts):
        frontier.record(ORIGIN + path, f'job-{index}', response)
    return interpret(frontier)


def categories(*receipts):
    return {(item.category, item.endpoint) for item in found(*receipts)}


PERSON = {'id': 1, 'lastName': 'Martin', 'email': 'jo.martin@mailbox.test'}


class SignalTests(unittest.TestCase):
    def assert_only(self, expected, *receipts):
        self.assertEqual({category for category, _ in categories(*receipts)}, set(expected))

    def test_personal_records_need_a_person_not_just_contact_fields(self):
        for positive in (PERSON, [PERSON], {'data': [{'attributes': {'fullName': 'Li', 'contact': {'emailAddress': 'li@mailbox.test'}}}]},
                         {'iban': 'FR7630006000011234567890189', 'phone': '0612345678'}, {'ssn': '123-45-6789', 'dob': '1980-01-02'}):
            with self.subTest(positive=positive):
                self.assert_only(['anonymous_data_access'], ('/c/1', data(positive)))
        for decoy in ({'name': 'Lyon', 'phone': '+33 4 00 00 00 00', 'address': '1 rue X'}, {'email': 'support@corp.test', 'phone': '0102030405'},
                      [{'company': 'Globex', 'email': 'contact@globex.test', 'phone': '+1 555 0100'}], {'email': '', 'lastName': 'x'},
                      {'email': 'j***@mailbox.test', 'lastName': '***'}, {'email': 'not-an-address', 'firstName': 'Ana'},
                      {'email_template': 'a@b.test', 'phone_code': '33'}, {'email': 'ana@mailbox.test'}, {'birthday': 'soon', 'lastName': 'Li'},
                      # Two different people in one list are not one person's record.
                      [{'email': 'ana@mailbox.test'}, {'lastName': 'Li'}]):
            with self.subTest(decoy=decoy):
                self.assert_only([], ('/c/1', data(decoy)))
        self.assert_only([], ('/c/1', data(PERSON, 401)))

    def test_required_authentication_on_siblings_strengthens_the_candidate(self):
        alone = found(('/api/v1/c', data(PERSON)))[0]
        beside = found(('/api/v1/a', data({}, 401)), ('/api/v1/b', data({}, 403)), ('/api/v1/c', data(PERSON)))[0]
        elsewhere = found(('/x/y/a', data({}, 401)), ('/x/y/b', data({}, 403)), ('/api/v1/c', data(PERSON)))[0]
        self.assertGreater(beside.confidence, alone.confidence)
        self.assertEqual(elsewhere.confidence, alone.confidence)

    def test_live_looking_secrets_and_not_samples(self):
        for body in (PRIVATE_KEY, 'k="sk_live_4eC39HqLyjWDarjtT1zdp7dc9"', 'AKIAIOSFODNN7ABCDEFG', 'ghp_16C7e42F292c6912E7710c838347Ae178B4a',
                     'h=$2b$12$KIXQ0n8Yw2l0w1C2d3E4fuO9sM7G5h6J7k8L9m0N1o2P3q4R5s6T7'):
            with self.subTest(body=body[:20]):
                self.assert_only(['secret_exposure'], ('/f', reply(body, kind='text/plain')))
        self.assert_only(['secret_exposure'], ('/f', data({'db': {'password': 'Xk29!vBq71'}})))
        for body in ('AKIAIOSFODNN7EXAMPLE', 'sk_live_XXXXXXXXXXXXXXXXXXXXXXXX', 'AIzaSyA1234567890abcdefghijklmnopqrstuv',
                     '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0B\n-----END PUBLIC KEY-----'):
            with self.subTest(body=body[:20]):
                self.assert_only([], ('/f', reply(body, kind='text/plain')))
        self.assert_only([], ('/f', data({'password': '********', 'api_key': None, 'secret': 'changeme1', 'csrf_token': 'a1b2c3d4e5', 'secretKey': 'aaaaaaaaaa'})))
        self.assert_only([], ('/f', reply(PRIVATE_KEY, 403, 'text/plain')))

    def test_error_output_counts_but_documentation_does_not(self):
        trace = 'Traceback (most recent call last):\n  File "/srv/a.py", line 4, in get\nKeyError'
        php = '<b>Warning</b>: x(): denied in <b>/var/www/a.php</b> on line <b>3</b>'
        self.assert_only(['error_disclosure'], ('/e', reply(f'<pre>{trace}</pre>', 500)))
        self.assert_only([], ('/e', reply(f'<pre><code>{trace}</code></pre>')))
        self.assert_only(['error_disclosure'], ('/e', reply(php)))
        self.assert_only([], ('/e', reply(f'<pre>{php}</pre>')))
        self.assert_only(['error_disclosure'], ('/e', data({'stack': 'Error\n    at f (/app/s.js:1:2)'}, 500)))
        self.assert_only(['error_disclosure'], ('/e', reply('SQLSTATE[42000]: near', 500, 'text/plain')))
        for body in ('<h1>Something went wrong</h1>', 'java.sql is a package', 'line 4'):
            self.assert_only([], ('/e', reply(body, 500)))

    def test_listings_cookies_and_cross_origin_rules(self):
        self.assert_only(['directory_listing'], ('/d', reply('<title>Index of /d</title><a href="../">Parent Directory</a>')))
        self.assert_only([], ('/d', reply('<title>Index of contents</title><a href="../">up</a>')))
        self.assert_only([], ('/d', reply('<title>Index of /d</title><a href="../">Parent Directory</a>', 403)))
        for cookie in ('sessionid=a1; Path=/', 'connect.sid=x; SameSite=Lax', 'auth_token=x'):
            self.assert_only(['session_cookie_flags'], ('/l', reply('x', set_cookie=cookie)))
        for cookie in ('sessionid=a1; HttpOnly', 'JSESSIONID=x; path=/; httponly', 'lang=fr', 'XSRF-TOKEN=t', 'session=; Max-Age=0',
                       'sid=x; expires=Thu, 01 Jan 1970 00:00:00 GMT', 'authority=x; HttpOnly'):
            self.assert_only([], ('/l', reply('x', set_cookie=cookie)))
        cors = {'access_control_allow_origin': '*', 'access_control_allow_credentials': 'true'}
        self.assert_only(['permissive_cors'], ('/a', data({}, 401, **cors)))
        self.assert_only([], ('/a', data({}, access_control_allow_origin='*')))
        self.assert_only([], ('/a', data({}, access_control_allow_origin='https://a.test', access_control_allow_credentials='true')))

    def test_administrative_functions_but_not_sign_in_or_help_pages(self):
        self.assert_only(['administrative_interface'], ('/admin/users', reply('<form method="post"><button>Ban</button></form>')))
        self.assert_only(['administrative_interface'], ('/actuator/env', data({'propertySources': []})))
        for path, response in (('/admin', reply('<form method=post><input type=password></form>')), ('/admin/help', reply('<h1>Help</h1>')),
                               ('/administrators', reply('<table></table>')), ('/admin/users', reply('<table></table>', 403)),
                               ('/debugging', data({'env': {}})), ('/status', data({'settings': {}}))):
            self.assert_only([], (path, response))

    def test_object_changing_links_but_not_sign_out(self):
        page = lambda *links: reply(''.join(f'<a href="{link}">x</a>' for link in links))
        self.assertEqual(categories(('/', page('/o/5/cancel', '/logout', '/o/5/edit', '/subscribe', '/cart/add?id=4&t=1'))),
                         {('state_change_over_get', '/o/{id}/cancel'), ('state_change_over_get', '/cart/add')})


class CandidateTests(unittest.TestCase):
    EVERYTHING = [('/api/c/5', data({**PERSON, 'phone': '+33 6 12 34 56 78'})), ('/k.txt', reply(PRIVATE_KEY, kind='text/plain')),
                  ('/e', reply('SQLSTATE[42000] secret-table-name', 500, 'text/plain')), ('/cfg', data({'password': 'Xk29!vBq71'})),
                  ('/d', reply('<title>Index of /d</title>Parent Directory private-file.zip')), ('/l', reply('x', set_cookie='sessionid=cookie-value-9')),
                  ('/a', data({}, access_control_allow_origin='*', access_control_allow_credentials='true')),
                  ('/admin/u', reply('<form method=post></form>')), ('/', reply('<a href="/o/5/delete?token=query-value-7">x</a>'))]

    def test_no_response_value_is_ever_emitted(self):
        rendered = json.dumps([item.to_dict() for item in found(*self.EVERYTHING)])
        for value in ('Martin', 'jo.martin', 'mailbox.test', '12 34 56', 'MIIEvQ', 'secret-table', 'Xk29', 'private-file', 'cookie-value', 'query-value'):
            self.assertNotIn(value, rendered)

    def test_every_category_is_covered_and_passes_the_supervisor(self):
        candidates = found(*self.EVERYTHING)
        self.assertEqual({item.category for item in candidates}, set(TEXT))
        for item in candidates:
            proposal = ProposedHypothesis(description=item.claim, evidence_job_ids=list(item.job_ids), validation_criterion=item.confirm[:240],
                                          alternative_explanations=list(item.alternatives), confidence=item.confidence)
            accepted, challenges, confidence = supervise(proposal, set(item.job_ids), set(item.job_ids), empty_state())
            self.assertTrue(accepted, (item.category, challenges))
            self.assertLessEqual(confidence, 0.6)
            self.assertEqual(item.to_dict()['verification'], 'unverified_candidate')
            self.assertLessEqual(len(item.confirm), 240)

    def test_candidates_cite_the_receipts_that_show_the_signal(self):
        by_category = {item.category: item for item in found(*self.EVERYTHING)}
        self.assertEqual(by_category['anonymous_data_access'].job_ids, ('job-0',))
        self.assertEqual(by_category['state_change_over_get'].job_ids, ('job-8',))
        frontier = Frontier([ORIGIN + '/'])
        frontier._offer(ORIGIN + '/o/5/delete', 'browser')  # observed, but no receipt supports it
        self.assertEqual(interpret(frontier), [])

    def test_result_is_stable_bounded_and_survives_odd_documents(self):
        self.assertEqual([item.to_dict() for item in found(*self.EVERYTHING)], [item.to_dict() for item in found(*self.EVERYTHING)])
        many = found(*[(f'/p{n}x', reply(PRIVATE_KEY, kind='text/plain')) for n in range(80)])
        self.assertEqual(len(many), 40)
        deep = {'email': 'a@b.test'}
        for _ in range(200):
            deep = {'a': deep, 'b': [1]}
        for body in ('[' * 3000, '{"a":', 'null', '5', json.dumps(deep)):
            found(('/x', reply(body, kind='application/json')))
        self.assertEqual(personal_records([[[[[[[[[[PERSON]]]]]]]]]]), [])


class HostileInputTests(unittest.TestCase):
    """Target-controlled text is parsed on the API event loop, so no body may stall it.

    Absolute limits depend on machine load. A slow case counts only when doubling the
    document clearly more than doubles its cost, which load cannot imitate.
    """

    @staticmethod
    def cost(unit, kind, status, size):
        body = (unit * (size // len(unit) + 1))[:size]
        started = time.process_time()
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/x', 'job', Response(status, {'content-type': [kind], 'link': [body], 'set-cookie': [body], 'location': [body],
                                                                            'access-control-allow-origin': [body]}, body))
        interpret(frontier)
        frontier.surface()
        return time.process_time() - started

    def test_crafted_documents_cost_grows_linearly(self):
        units = ['<pre', '<pre>', '</pre>', '<', '<!', '<![', '<!--', '</', '<a ', '<a href="', "<a href='/x", '<script>', '<script>"/a"+', '<form><input name=',
                 'at (/', 'at x(/a', '/a', './', 'in C:\\a', 'Warning: x in /a', 'Traceback (most recent call last)File "', 'at a.', '-----BEGIN PRIVATE KEY-----',
                 '$2b$12$', '"/a', "'/a'+", '`${', '`/a/${b}/', 'a="/x";', '"/a/"+b+"/c"', '{"a":', '[', '[[', '"password":"<', 'allow: /', '<loc>', '&#', '&a',
                 'Index of /', 'href=', 'url=', '\n\n', 'sitemap: ', '/:', '{', '=', '"', '`']
        slow = []
        for unit in units:
            for kind in ('text/html', 'application/json', 'application/javascript', 'text/plain', 'application/xml'):
                for status in (200, 500) if kind == 'text/html' else (200,):
                    if self.cost(unit, kind, status, 16_000) < 0.2:
                        continue
                    small = min(self.cost(unit, kind, status, 8_000) for _ in range(3))
                    large = min(self.cost(unit, kind, status, 16_000) for _ in range(3))
                    if large > 0.2 and large > 3 * small:
                        slow.append((round(small, 2), round(large, 2), unit, kind, status))
        self.assertEqual(slow, [])

    def test_headers_are_bounded_when_parsed(self):
        raw = 'HTTP/1.1 200 OK\r\n' + ''.join(f'X-{n}: {"v" * 20_000}\r\n' for n in range(400)) + '\r\nbody'
        parsed = parse_response(raw)
        self.assertLessEqual(len(parsed.headers), 200)
        self.assertEqual({len(value) for values in parsed.headers.values() for value in values}, {8000})
        self.assertEqual(parsed.body, 'body')

    def test_hostile_json_values_are_processed_quickly(self):
        for value in ('<' * 90_000, '*' * 90_000, 'a@' * 45_000, 'a.' * 45_000, '+1' * 45_000, 'x' * 90_000):
            for key in ('password', 'email', 'phone', 'address', 'dob', 'iban'):
                started = time.process_time()
                found(('/x', data({key: value, 'lastName': value})))
                self.assertLess(time.process_time() - started, 1.2, (key, value[:4]))

    def test_each_response_is_interpreted_once_and_again_when_it_changes(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/a', 'j1', data(PERSON))
        with patch('orchestrator.receipt_interpretation._signals', wraps=_signals) as calls:
            interpret(frontier)
            frontier.record(ORIGIN + '/b', 'j2', data({}))
            self.assertEqual(len(interpret(frontier)), 1)
            self.assertEqual(calls.call_count, 2)
            frontier.record(ORIGIN + '/a', 'j3', data({'id': 1}))
            self.assertEqual(interpret(frontier), [])
        self.assertIs(frontier.surface(), frontier.surface())


class RecordingTests(MappingCase):
    ARCHIVE_ERROR = 'Traceback (most recent call last):\n  File "fixture-debug-sentinel.py", line 4\n'

    def retained_run(self):
        state = SessionRunState(SID, OWNER, 'web_mapping', HOST, 'expert')
        state.scope_digest = '0' * 64
        state.frontier = Frontier([ORIGIN + '/archive/status'])
        source = ORIGIN + '/archive/status'
        response = reply(self.ARCHIVE_ERROR, status=500, kind='text/plain')
        state.frontier.record(source, 'initial-receipt', response)
        state.frontier.record_confirmation('repeat', source, 'second-receipt', response)
        self.evidence_canonical.update({'initial-receipt': 'source-evidence', 'second-receipt': 'repeat-evidence'})
        engine = AutonomousEngine()
        engine._runs[SID] = state
        return engine, state

    async def test_candidates_reach_research_with_catalogued_evidence(self):
        engine, state = self.retained_run()
        ingest = AsyncMock(return_value=['h-1'])
        with patch.object(research_store, 'ingest_candidates', ingest), \
                patch('agents.autonomous_engine.execution_authorization.propose', AsyncMock()) as propose:
            await engine._finalize_observations(state, 'Saved archive observations reviewed')
        propose.assert_not_awaited()
        sid, owner, scope, items = ingest.await_args.args
        self.assertEqual((sid, owner, scope, [item['category'] for item in items]),
                         (SID, OWNER, state.scope_digest, ['error_disclosure']))
        self.assertEqual(items[0]['evidence'], ['source-evidence', 'repeat-evidence'])
        self.assertEqual(state.candidate_record, {'status': 'recorded', 'recorded': 1, 'rejected_by_supervisor': [],
                                                  'hypothesis_ids': ['h-1'], 'verification': 'unverified'})
        facts = list(self.reasoning_records[SID]['state']['observations'].values())
        self.assertIn(('http_response', 'HTTP 500 text', 'source-evidence'),
                      [(item['kind'], item['summary'], item['evidence_ref']) for item in facts])
        self.assertEqual({item['evidence_ref'] for item in facts}, set(items[0]['evidence']))
        self.assertNotIn('fixture-debug-sentinel', json.dumps(items))

    async def test_an_unavailable_ledger_does_not_change_the_map_and_is_reported(self):
        engine, state = self.retained_run()
        before = state.frontier.surface()
        with patch.object(research_store, 'ingest_candidates', AsyncMock(side_effect=HTTPException(503, 'private-detail'))):
            await engine._finalize_observations(state, 'Saved archive observations reviewed')
        self.assertEqual((state.run_state, state.candidate_record), ('completed', {'status': 'unavailable', 'recorded': 0}))
        self.assertEqual(state.frontier.surface(), before)
        self.assertNotIn('private-detail', json.dumps(state.candidate_record))

    async def test_a_step_budget_also_keeps_what_was_found(self):
        # A passive signal can be catalogued immediately; a pending verification stays unconfirmed.
        ingest = AsyncMock(return_value=['h-1'])
        site = {'/': html('/docs/config', '/docs/status'), '/docs/config': (200, 'text/plain', PRIVATE_KEY),
                '/docs/status': (500, 'text/plain', self.ARCHIVE_ERROR)}
        with self.lab(site) as lab, patch.object(research_store, 'ingest_candidates', ingest), \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', '/docs/config', '/docs/status', steps=3)
        self.assertEqual(status['reason_code'], 'step_budget_exhausted')
        self.assertCountEqual(lab.sent, site)
        self.assertEqual({item['category']: item['confirmation'] for item in status['candidates']},
                         {'secret_exposure': 'not_applicable', 'error_disclosure': 'pending'})
        self.assertEqual([item['category'] for item in ingest.await_args.args[3]], ['secret_exposure'])
        self.assertEqual(status['candidate_record']['status'], 'recorded')

    async def test_a_claim_rejected_before_is_not_proposed_again_on_the_same_evidence(self):
        ingest = AsyncMock(return_value=[])
        engine, state = self.retained_run()
        with patch.object(research_store, 'ingest_candidates', ingest), \
                patch('orchestrator.reasoning.supervise', return_value=(False, ['previously_rejected_without_new_evidence'], .1)) as supervise:
            await engine._finalize_observations(state, 'Saved archive observations reviewed')
        self.assertEqual(ingest.await_args.args[3], [])
        self.assertEqual(state.candidate_record['rejected_by_supervisor'][0]['challenges'], ['previously_rejected_without_new_evidence'])
        self.assertEqual(supervise.call_args.args[0].evidence_job_ids, ['source-evidence', 'repeat-evidence'])

    async def test_identity_is_stable_and_a_decided_candidate_is_left_alone(self):
        store, rows = ResearchStore(), []
        item = {**found(('/api/c/5', data(PERSON)))[0].to_dict(), 'evidence': ['e-1']}
        create, transition = AsyncMock(), AsyncMock()
        with patch.object(store, 'create', create), patch.object(store, 'transition', transition), \
                patch('memory.research.team_store.view', AsyncMock(side_effect=lambda *_: {'research_hypotheses': rows})):
            first = await store.ingest_candidates('s', 'o', 'scope', [item])
            rows.append({'id': first[0], 'state': 'OBSERVED'})         # crash between the two writes
            await store.ingest_candidates('s', 'o', 'scope', [item])
            for decided in ('HYPOTHESIZED', 'REJECTED', 'CONFIRMED', 'INCONCLUSIVE'):
                rows[0]['state'] = decided
                self.assertEqual(await store.ingest_candidates('s', 'o', 'scope', [{**item, 'evidence': ['e-2']}]), first)
            other = await store.ingest_candidates('s', 'o', 'another-scope', [item])
        self.assertNotEqual(other, first)
        self.assertEqual((create.await_count, transition.await_count), (2, 3))
        hypothesis = create.await_args_list[0].args[2].hypothesis
        self.assertEqual((hypothesis.vulnerability_class, hypothesis.supporting_evidence), ('access_control', ['e-1']))
        self.assertTrue(uuid.UUID(first[0]))


if __name__ == '__main__':
    unittest.main()
