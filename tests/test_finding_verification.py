"""Independent saved-evidence controls, durable review and isolation; no traffic."""
import copy
import json
from contextlib import ExitStack
from types import SimpleNamespace
import uuid
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from pydantic import ValidationError
from api.auth import TokenData, create_token
from memory.finding_verification import (
    Candidate, ContentControl, Review, Validation, VerificationStore, advance, current, duplicate_key, verify_content,
)
from memory.team_tasks import digest, materialize
from tests.support import OfflineCase
from memory.team_tasks import TeamStore


def review(state, revision, **kwargs):
    return Review(request_id=uuid.uuid4(), expected_revision=revision, state=state,
                  reason='Independent inspection of saved lab observations', **kwargs)


def validation(positive='p1', negative='n1', **kwargs):
    values = dict(steps=['Reset the synthetic fixture', 'Read the controlled private object as the other account'],
        evidence_references=[positive], negative_control_references=[negative],
        ownership_references=['owner'], permission_references=['permission'],
        account_and_object='Researcher accounts A and B; object owned by A',
        expected_permission='B must be denied access to the private object',
        meaningful_content='Private synthetic marker in original JSON; generic HTTP 200 excluded',
        demonstrated_impact='B reads the private synthetic object',
        clean_state_procedure='Reset lab fixture and use fresh isolated sessions',
        clean_state=True, negative_control_passed=True, controlled_accounts_and_objects=True,
        meaningful_content_confirmed=True, observed_behavior='violation')
    return Validation(**{**values, **kwargs})


class FindingVerification(OfflineCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.events = []
        self.pending = []
        self.session = SimpleNamespace(id='engagement', user_id='owner', scope={'targets':['app.example.test']}, metadata_={})
        async def commit():
            self.events.extend(copy.deepcopy(row.metadata_) for row in self.pending)
            self.pending.clear()
        self.db = SimpleNamespace(add=self.pending.append, commit=AsyncMock(side_effect=commit))
        cm = AsyncMock(); cm.__aenter__.return_value = self.db
        self.stack = ExitStack()
        self.stack.enter_context(patch('memory.team_tasks.async_session', return_value=cm))
        self.stack.enter_context(patch('memory.team_tasks.owned_engagement', AsyncMock(return_value=self.session)))
        self.stack.enter_context(patch.object(TeamStore, '_events', AsyncMock(side_effect=lambda *args: copy.deepcopy(self.events))))
        self.store = TeamStore()

    async def asyncTearDown(self):
        self.stack.close()
        await super().asyncTearDown()


    async def seed(self):
        for ref in ['initial', 'owner', 'permission', 'p1', 'n1', 'p2', 'n2']:
            self.events.append({'collection': 'evidence', 'entity_id': ref,
                'sequence': len(self.events) + 1, 'id': str(uuid.uuid4()),
                'data': {'id': ref, 'hashes': {'content_sha256': digest({'ref': ref})},
                         'source_kind': 'chat', 'source_id': ref}})
        self.events.append({'collection': 'tasks', 'entity_id': 'specialist',
            'sequence': len(self.events) + 1, 'id': str(uuid.uuid4()),
            'data': {'id': 'specialist', 'specialty': 'authorization',
                     'result': {'evidence_references': ['initial']}}})
        from tests.test_authorization_review import fixture, encoded
        self.session.scope = {'targets': ['lab.test']}
        self.mapped = fixture()
        for identity in self.mapped['identities'].values():
            identity['credentials'] = {}
        template = self.mapped['captures']['c2']
        for cid, source_id, private in [('c1', 'owner', True), ('c2', 'p1', True),
                ('n1', 'n1', False), ('p2', 'p2', True), ('n2', 'n2', False)]:
            capture = copy.deepcopy(template)
            capture['identity_id'] = 'a' if cid == 'c1' else 'b'
            capture['evidence_id'] = source_id
            payload = b'{"secret":"synthetic-private-marker"}' if private else b'{"error":"denied"}'
            capture['original']['response_b64'] = encoded(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n' + payload)
            self.mapped['captures'][cid] = capture
        self.mapped['objects']['o']['evidence_ids'] = ['owner']
        self.stack.enter_context(patch('memory.application_map.application_map._load',
            AsyncMock(side_effect=lambda *args, **options: (self.session, None, self.mapped))))
        self.verification = VerificationStore()
        self.body = Candidate(request_id=uuid.uuid4(), title='Private object exposed',
            underlying_cause='Missing object authorization', affected_workflow='Read private object',
            hypothesis='Other account can read object', expected_behavior='Deny other account',
            evidence_references=['initial'], specialist_task_id='specialist',
            potential_escalation='Other object classes are untested')
        event = await self.verification.create('engagement', 'owner', self.body)
        return event['data']

    async def step(self, finding, target, **kwargs):
        event = await self.verification.review('engagement', 'owner', finding['id'],
            review(target, finding['revision'], **kwargs))
        return event['data']

    async def test_independent_lab_path_persists_signoff_and_stops(self):
        finding = await self.seed()
        finding = await self.step(finding, 'hypothesis')
        control = ContentControl(object_id='o', owner_capture_id='c1', outsider_capture_id='c2',
                                 negative_capture_id='n1', private_json_key='secret')
        finding = await self.step(finding, 'tested', validation=validation(content_control=control))
        finding = await self.step(finding, 'reproduced', validation=validation('p2', 'n2',
            content_control=control.model_copy(update={'outsider_capture_id': 'p2', 'negative_capture_id': 'n2'})))
        with self.assertRaises(HTTPException):
            await self.step(finding, 'reviewed')
        finding = await self.step(finding, 'reviewed', human_signoff=True)
        finding = await self.step(finding, 'reportable', human_signoff=True)
        self.assertTrue(finding['stop_testing'])
        self.assertEqual(finding['human_signoff']['actor'], 'owner')
        self.assertEqual(finding['test']['demonstrated_impact'], 'B reads the private synthetic object')
        # Re-materializing persisted events is the restart path; no worker is invoked.
        restored = materialize(copy.deepcopy(self.events))['verification_findings'][finding['id']]
        self.assertEqual(restored, finding)
        view = await VerificationStore().view('engagement', 'owner')
        self.assertTrue(view['findings'][0]['ready_for_external_submission'])
        self.assertEqual(view['private_program_duplicates'], 'unknown')
        from orchestrator.research_verifier import inspect_finding
        verified = await inspect_finding(self.db, 'engagement', 'owner', finding['id'],
            materialize(self.events), self.session.scope)
        self.assertTrue(verified['confirmed'])
        self.assertEqual(len(verified['checks']), 2)
        self.assertFalse(verified['discovery_prompt_used'])
        # Replay a retained reportable revision with missing human approval.
        for approval in ('human_review', 'human_signoff'):
            with self.subTest(missing_approval=approval):
                incomplete_events = copy.deepcopy(self.events)
                incomplete_state = materialize(incomplete_events)
                incomplete_state['verification_findings'][finding['id']][approval] = None
                checked = await inspect_finding(self.db, 'engagement', 'owner', finding['id'],
                    incomplete_state, self.session.scope)
                self.assertFalse(checked['confirmed'])
                self.assertEqual(len(checked['checks']), 2)
                with patch.object(TeamStore, '_events', AsyncMock(return_value=incomplete_events)):
                    shown = (await self.verification.view('engagement', 'owner'))['findings'][0]
                self.assertEqual(shown['state'], 'reportable')
                self.assertFalse(shown['ready_for_external_submission'])
        from memory.research import ResearchStore, CreateHypothesis, ResearchTransition
        from tests.test_research import hypothesis
        research = ResearchStore()
        event = await research.create('engagement', 'owner', CreateHypothesis(
            request_id=uuid.uuid4(), hypothesis=hypothesis(supporting_evidence=['initial'])))
        item = event['data']
        for target in ('HYPOTHESIZED', 'PLANNED', 'TESTED', 'CONFIRMED'):
            event = await research.transition('engagement', 'owner', item['id'], ResearchTransition(
                request_id=uuid.uuid4(), expected_revision=item['revision'], state=target,
                reason='Check independent controls and existing human signoff',
                evidence_references=['p1','p2'] if target=='TESTED' else [],
                finding_id=finding['id'] if target=='CONFIRMED' else None))
            item = event['data']
        self.assertTrue(item['independent_verification']['confirmed'])
        self.assertTrue((await research.view('engagement','owner'))['hypotheses'][0]['confirmed'])
        # A pre-upgrade report may have separate catalog IDs with a shared job lineage.
        legacy_events = copy.deepcopy(self.events)
        legacy_state = materialize(legacy_events)
        for ref in ('p1', 'p2'):
            alias = legacy_state['evidence'][ref]
            alias['job_id'] = 'shared-legacy-job'
            legacy_state['verification_findings'][finding['id']]['evidence_snapshot'][ref] = digest(alias)
        with patch.object(TeamStore, '_events', AsyncMock(return_value=legacy_events)):
            legacy_view = await self.verification.view('engagement', 'owner')
            self.assertFalse(legacy_view['findings'][0]['ready_for_external_submission'])
        legacy = await inspect_finding(self.db, 'engagement', 'owner', finding['id'], legacy_state, self.session.scope)
        self.assertFalse(legacy['confirmed'])
        self.mapped['captures']['p2']['expired'] = True
        view = await self.verification.view('engagement', 'owner')
        self.assertFalse(view['findings'][0]['ready_for_external_submission'])
        self.assertFalse((await research.view('engagement','owner'))['hypotheses'][0]['confirmed'])
        self.assertFalse((await inspect_finding(self.db, 'engagement', 'owner', finding['id'],
            materialize(self.events), self.session.scope))['confirmed'])

    async def test_no_skips_reuse_stale_revision_or_model_agreement(self):
        finding = await self.seed()
        for target in ['tested', 'reproduced', 'reviewed', 'reportable']:
            with self.assertRaises(HTTPException):
                await self.step(finding, target, human_signoff=True)
        finding = await self.step(finding, 'hypothesis')
        with self.assertRaises(HTTPException):
            await self.step(finding, 'tested')
        with self.assertRaises(HTTPException):
            await self.verification.review('engagement', 'owner', finding['id'], review('tested', 1, validation=validation()))
        finding = await self.step(finding, 'tested', validation=validation())
        with self.assertRaises(HTTPException):
            await self.step(finding, 'reproduced', validation=validation())
        finding = await self.step(finding, 'reproduced', validation=validation('p2', 'n2'))
        with self.assertRaises(HTTPException):
            await self.step(finding, 'reviewed', human_signoff=True)
        with self.assertRaises(ValidationError):
            Review(request_id=uuid.uuid4(), expected_revision=3, state='reportable', reason='Models agree', confidence=1)

    async def test_secure_misleading_missing_and_alias_controls(self):
        finding = await self.seed()
        finding = await self.step(finding, 'hypothesis')
        for behavior in ['expected', 'ambiguous']:
            with self.assertRaises(HTTPException):
                await self.step(finding, 'tested', validation=validation(observed_behavior=behavior))
        for changes in [{'evidence_references': ['foreign']}, {'negative_control_references': ['p1']}]:
            with self.assertRaises(HTTPException):
                await self.step(finding, 'tested', validation=validation(**changes))
        state = materialize(self.events)
        state['evidence']['n1']['source_id'] = 'p1'
        with self.assertRaises(HTTPException):
            advance(finding, review('tested', finding['revision'], validation=validation()), state, self.session.scope, 'owner')
        with self.assertRaises(ValidationError):
            validation(meaningful_content='   ')
        for field in ['clean_state', 'negative_control_passed', 'controlled_accounts_and_objects', 'meaningful_content_confirmed']:
            with self.assertRaises(ValidationError):
                validation(**{field: False})
        blocked = await self.step(finding, 'inconclusive', smallest_missing_validation='Inspect private JSON marker against a public-page control')
        self.assertEqual(blocked['state'], 'inconclusive')
        rejected = await self.step(await self.step(blocked, 'hypothesis'), 'rejected')
        self.assertEqual(rejected['state'], 'rejected')

    async def test_scope_evidence_revocation_and_revalidation(self):
        finding = await self.seed()
        finding = await self.step(finding, 'hypothesis')
        self.session.scope = {'targets': ['changed.example.test']}
        with self.assertRaises(HTTPException):
            await self.step(finding, 'tested', validation=validation())
        blocked = await self.step(finding, 'blocked', smallest_missing_validation='Recheck authorization under changed scope')
        finding = await self.step(blocked, 'hypothesis')
        finding = await self.step(finding, 'tested', validation=validation())
        state = materialize(self.events)
        del state['evidence']['p1']
        self.assertFalse(current(finding, state, self.session.scope))
        with self.assertRaises(HTTPException):
            advance(finding, review('reproduced', finding['revision'], validation=validation('p2', 'n2')),
                    state, self.session.scope, 'owner')

    async def test_history_exposes_recorded_revisions_and_control_provenance(self):
        events = [
            {'id': 'event-2', 'sequence': 6, 'timestamp': '2026-11-19T09:15:00Z', 'data': {'revision': 2}},
            {'id': 'event-3', 'sequence': 9, 'timestamp': '2026-11-19T09:17:00Z', 'data': {
                'revision': 3, 'state': 'tested', 'reviewer_role': 'human_reviewer',
                'reviewer_id': 'fixture-private-account', 'reason': 'Verified test password=fixture-private-reason',
                'specialist_task_id': 'specialist', 'evidence_references': ['initial'],
                'evidence_snapshot': {'initial': 'a' * 64, 'malformed': 'fixture-private-digest'},
                'test': {'evidence_references': ['p1'], 'negative_control_references': ['n1'],
                    'ownership_references': ['owner-evidence'], 'permission_references': ['permissions'],
                    'steps': ['fixture-private-procedure']},
            }},
        ]
        identity = TokenData(user_id='owner', username='owner', role='pentester', skill_level='expert')
        headers = {'Authorization': 'Bearer ' + create_token('owner', 'owner', 'pentester', 'expert')}
        path = '/api/team/engagement/findings/finding/history'
        with patch('api.auth.current_identity', AsyncMock(return_value=identity)), \
             patch('memory.finding_verification.team_store.event_page', AsyncMock(return_value=(events, True))) as ledger:
            result = await self.client.get(path + '?before_sequence=20&limit=2', headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.headers['Cache-Control'], 'no-store')
            self.assertEqual((await self.client.get(path + '?limit=100', headers=headers)).status_code, 422)
        ledger.assert_awaited_once_with('engagement', 'owner', None, 2, before=20,
            entity=('verification_findings', 'finding'))
        body = result.json()
        self.assertEqual(body['next_before_sequence'], 6)
        self.assertEqual(body['rejected_records'], 1)
        [revision] = body['revisions']
        self.assertEqual((revision['revision'], revision['state'], revision['actor']), (3, 'tested', 'human_reviewer'))
        self.assertEqual(revision['evidence_snapshot'], {'initial': 'a' * 64})
        self.assertEqual(revision['references'], {'candidate_evidence': ['initial'], 'test_evidence': ['p1'],
            'test_negative_control': ['n1'], 'test_ownership': ['owner-evidence'], 'test_permission': ['permissions']})
        self.assertNotIn('fixture-private-', result.text)

    async def test_distinct_catalog_ids_do_not_hide_shared_job_or_capture(self):
        finding = await self.step(await self.seed(), 'hypothesis')
        state = materialize(self.events)
        state['evidence']['p1']['job_id'] = 'shared-job'
        state['evidence']['n1']['job_id'] = 'shared-job'
        with self.assertRaisesRegex(HTTPException, 'Negative controls must use separate'):
            advance(finding, review('tested', finding['revision'], validation=validation()),
                    state, self.session.scope, 'owner')
        del state['evidence']['n1']['job_id']
        state['evidence']['p1']['hashes']['capture_sha256'] = digest({'capture': 'duplicate'})
        state['evidence']['p2']['hashes']['capture_sha256'] = digest({'capture': 'duplicate'})
        finding = advance(finding, review('tested', finding['revision'], validation=validation()),
                          state, self.session.scope, 'owner')
        with self.assertRaisesRegex(HTTPException, 'Reproduction needs fresh'):
            advance(finding, review('reproduced', finding['revision'], validation=validation('p2', 'n2')),
                    state, self.session.scope, 'owner')
        # Equal summaries or equal output hashes alone can come from separate runs.
        state['evidence']['p2']['hashes'] = {'content_sha256': state['evidence']['p1']['hashes']['content_sha256']}
        reproduced = advance(finding, review('reproduced', finding['revision'], validation=validation('p2', 'n2')),
                             state, self.session.scope, 'owner')
        self.assertEqual(reproduced['state'], 'reproduced')

    async def test_duplicate_retry_conflict_and_attribution(self):
        finding = await self.seed()
        retried = await self.verification.create('engagement', 'owner', self.body)
        self.assertTrue(retried['duplicate'])
        with self.assertRaises(HTTPException):
            await self.verification.create('engagement', 'owner', self.body.model_copy(update={'title': 'Changed'}))
        duplicate = await self.verification.create('engagement', 'owner', self.body.model_copy(update={'request_id': uuid.uuid4()}))
        self.assertEqual(duplicate['data']['local_duplicate_candidates'], [finding['id']])
        self.assertEqual(duplicate_key(' MISSING  authorization ', 'READ'), duplicate_key('missing authorization', 'read'))
        with self.assertRaises(HTTPException):
            await self.verification.create('engagement', 'owner', self.body.model_copy(update={'request_id': uuid.uuid4(), 'evidence_references': ['owner']}))

    async def test_owner_denial_storage_failure_and_review_retry(self):
        finding = await self.seed()
        with patch('memory.team_tasks.owned_engagement', AsyncMock(side_effect=HTTPException(404))):
            with self.assertRaises(HTTPException):
                await self.verification.view('engagement', 'outsider')
            with self.assertRaises(HTTPException):
                await self.step(finding, 'hypothesis')
        body = review('hypothesis', 1)
        first = await self.verification.review('engagement', 'owner', finding['id'], body)
        retry = await self.verification.review('engagement', 'owner', finding['id'], body)
        self.assertEqual(first['id'], retry['id'])
        self.assertTrue(retry['duplicate'])
        before = copy.deepcopy(self.events)
        self.db.commit.side_effect = RuntimeError('Storage unavailable')
        with self.assertRaises(RuntimeError):
            await self.step(first['data'], 'tested', validation=validation())
        self.assertEqual(self.events, before)

    async def test_original_content_controls_reject_generic_success_and_public_access(self):
        await self.seed()
        control = ContentControl(object_id='o', owner_capture_id='c1', outsider_capture_id='c2',
                                 negative_capture_id='n1', private_json_key='secret')
        state = materialize(self.events)
        run = validation(content_control=control).model_dump()
        self.assertTrue(verify_content(self.mapped, control, run, state)['private_content_match'])
        from tests.test_authorization_review import encoded
        original = self.mapped['captures']['c2']['original']['response_b64']
        self.mapped['captures']['c2']['original']['response_b64'] = encoded(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nPublic login page')
        with self.assertRaises(HTTPException):
            verify_content(self.mapped, control, run, state)
        self.mapped['captures']['c2']['original']['response_b64'] = original
        self.mapped['permissions']['p']['expected'] = 'allow'
        with self.assertRaises(HTTPException):
            verify_content(self.mapped, control, run, state)

    # ---- differential content control: any response format, no hand-named key ----

    INVOICE = ('<h1>Invoice 1001</h1><p>Bill to: Alice Martin (alice.martin@example.test)</p>'
               '<p>14 Birch Lane, Springfield</p>')
    BOB = '<h1>Invoice 2002</h1><p>Bill to: Bob Keller (bob.keller@example.test)</p><p>9 Quarry Road, Shelbyville</p>'

    def page_capture(self, identity, evidence, route, body, status=200):
        from tests.test_authorization_review import encoded
        raw = ('<html><body><main>%s</main><i class="nonce">%s</i></body></html>' % (body, evidence)).encode()
        response = (f'HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {len(raw)}\r\n\r\n'
                    ).encode() + raw
        request = f'GET {route} HTTP/1.1\r\nHost: lab.test\r\n\r\n'.encode()
        return {'identity_id': identity, 'evidence_id': evidence, 'method': 'GET', 'origin': 'https://lab.test',
                'route': route, 'expired': False,
                'original': {'url': f'https://lab.test{route}', 'request_b64': encoded(request),
                             'response_b64': encoded(response)}}

    async def differential_setup(self, leak=None):
        await self.seed()
        for ref in ('r1', 'r2'):
            self.events.append({'collection': 'evidence', 'entity_id': ref, 'sequence': len(self.events) + 1,
                'id': str(uuid.uuid4()), 'data': {'id': ref, 'hashes': {'content_sha256': digest({'ref': ref})},
                                                   'source_kind': 'chat', 'source_id': ref}})
        leak = leak or self.INVOICE
        gone = '<h1>Not found</h1><p>No such invoice.</p>'
        captures = self.mapped['captures']
        captures.clear()
        captures.update({
            'c1': self.page_capture('a', 'owner', '/item', leak),
            'c2': self.page_capture('b', 'p1', '/item', leak), 'n1': self.page_capture('b', 'n1', '/gone', gone, 404),
            'r1': self.page_capture('b', 'r1', '/mine', self.BOB),
            'p2': self.page_capture('b', 'p2', '/item', leak), 'n2': self.page_capture('b', 'n2', '/gone2', gone, 404),
            'r2': self.page_capture('b', 'r2', '/mine2', self.BOB)})
        self.mapped['identities'].update({'anon': {'active': True, 'researcher_controlled': True, 'credentials': {}}})
        control = ContentControl(object_id='o', owner_capture_id='c1', outsider_capture_id='c2',
                                 negative_capture_id='n1', requester_control_capture_id='r1')
        return control, materialize(self.events)

    def differential_run(self, control, positive='p1', negative='n1', control_ref='r1', **kwargs):
        return validation(positive, negative, content_control=control,
                          negative_control_references=[negative, control_ref], **kwargs).model_dump()

    async def test_differential_control_verifies_a_non_json_leak_without_a_named_key(self):
        control, state = await self.differential_setup()
        run = self.differential_run(control)
        verified = verify_content(self.mapped, control, run, state)
        self.assertEqual((verified['method'], verified['evidence_strength'], verified['private_content_match'],
                          verified['negative_content_match']), ('differential', 'strong', True, False))
        self.assertRegex(verified['owner_content_sha256'], r'^[0-9a-f]{64}$')
        self.assertEqual(verified, verify_content(self.mapped, control, run, state))
        for private in ('alice.martin', 'Birch Lane', 'Invoice 1001'):
            self.assertNotIn(private, json.dumps(verified))

    async def test_differential_control_rejects_weak_expected_public_or_unlinked_evidence(self):
        control, state = await self.differential_setup()
        run = self.differential_run(control)
        with self.assertRaises(ValidationError):
            ContentControl(object_id='o', owner_capture_id='c1', outsider_capture_id='c2', negative_capture_id='n1')
        with self.assertRaises(ValidationError):
            control.model_copy(update={'private_json_key': 'secret'}).model_validate(
                {**control.model_dump(), 'private_json_key': 'secret'})
        cases = {
            'refused outsider': lambda: self.mapped['captures'].update(
                c2=self.page_capture('b', 'p1', '/item', 'Access denied', 403)),
            'expected allow': lambda: self.mapped['permissions']['p'].update(expected='allow'),
            'negative holds the owner data': lambda: self.mapped['captures'].update(
                n1=self.page_capture('b', 'n1', '/gone', self.INVOICE)),
            'own-object control holds the owner data': lambda: self.mapped['captures'].update(
                r1=self.page_capture('b', 'r1', '/mine', self.INVOICE)),
            'only name and address leak': lambda: self.mapped['captures'].update(
                c1=self.page_capture('a', 'owner', '/item', 'Alice Martin 14 Birch Lane, Springfield'),
                c2=self.page_capture('b', 'p1', '/item', 'Alice Martin 14 Birch Lane, Springfield')),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                snapshot = copy.deepcopy(self.mapped)
                mutate()
                with self.assertRaises(HTTPException) as error:
                    verify_content(self.mapped, control, run, state)
                self.assertEqual(error.exception.status_code, 409)
                self.mapped.clear()
                self.mapped.update(snapshot)
        public = control.model_copy(update={'anonymous_capture_id': 'a1'})
        self.mapped['captures']['a1'] = self.page_capture('anon', 'a1', '/item', self.INVOICE)
        with self.assertRaises(HTTPException) as error:
            verify_content(self.mapped, public, self.differential_run(public), state)
        self.assertEqual(error.exception.status_code, 409)
        with self.assertRaises(HTTPException) as error:
            verify_content(self.mapped, control, validation('p1', 'n1', content_control=control).model_dump(), state)
        self.assertEqual(error.exception.status_code, 422)

    async def test_differential_path_reaches_reportable_and_is_reverified_at_report_time(self):
        control, _ = await self.differential_setup()
        finding = (await self.verification.create('engagement', 'owner', self.body))['data']
        finding = await self.step(finding, 'hypothesis')
        finding = await self.step(finding, 'tested', validation=validation(
            content_control=control, negative_control_references=['n1', 'r1']))
        again = control.model_copy(update={'outsider_capture_id': 'p2', 'negative_capture_id': 'n2',
                                           'requester_control_capture_id': 'r2'})
        finding = await self.step(finding, 'reproduced', validation=validation(
            'p2', 'n2', content_control=again, negative_control_references=['n2', 'r2']))
        finding = await self.step(finding, 'reviewed', human_signoff=True)
        finding = await self.step(finding, 'reportable', human_signoff=True)
        self.assertEqual(finding['test']['content_verification']['method'], 'differential')
        from orchestrator.research_verifier import inspect_finding
        from memory.professional_reports import assert_verified
        state = materialize(self.events)
        verified = await inspect_finding(self.db, 'engagement', 'owner', finding['id'], state, self.session.scope)
        self.assertTrue(verified['confirmed'])
        assert_verified(finding, state, self.session.scope, self.mapped)
        self.mapped['captures']['c2'] = self.page_capture('b', 'p1', '/item', 'Access denied', 403)
        with self.assertRaises(HTTPException):
            assert_verified(finding, state, self.session.scope, self.mapped)
        changed = await inspect_finding(self.db, 'engagement', 'owner', finding['id'], state, self.session.scope)
        self.assertFalse(changed['confirmed'])

    async def test_every_differential_control_capture_is_scope_checked(self):
        control, _ = await self.differential_setup()
        finding = (await self.verification.create('engagement', 'owner', self.body))['data']
        finding = await self.step(finding, 'hypothesis')
        from tests.test_authorization_review import encoded
        outside = self.mapped['captures']['r1']['original']
        outside['url'] = 'https://out-of-scope.test/mine'
        outside['request_b64'] = encoded(b'GET /mine HTTP/1.1\r\nHost: out-of-scope.test\r\n\r\n')
        with self.assertRaises(HTTPException) as error:
            await self.step(finding, 'tested', validation=validation(
                content_control=control, negative_control_references=['n1', 'r1']))
        self.assertEqual(error.exception.status_code, 409)
