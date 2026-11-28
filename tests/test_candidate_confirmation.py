"""Controlled confirmation regressions: outcomes, control choice, dispatch, recovery. Offline."""
import asyncio
import json
import unittest
from unittest.mock import AsyncMock, patch

from agents import autonomous_engine as ae
from memory.research import research_store
from orchestrator.investigation_frontier import ROLES, Frontier, Response, command_for, role_of, template, unsafe
from orchestrator.receipt_interpretation import control_url, interpret, outstanding
from tests.test_receipt_interpretation import PERSON, PRIVATE_KEY, data, reply
from tests.test_web_mapping import OWNER, ORIGIN, SID, ApprovalTests, MappingCase, RecoveryTests, ScopeTests, html
from worker.policy import validate_worker_command

PERSON_PAGE = (200, 'application/json', json.dumps(PERSON))
ABSENT = '/api/c/999999999'
PROVEN = {'/': html('/api/c/5'), '/api/c/5': PERSON_PAGE}


def outcome(path, first, repeat=None, control=None):
    frontier = Frontier([ORIGIN + '/'])
    frontier.record(ORIGIN + path, 'map', first)
    item = interpret(frontier)[0]
    if repeat is not None:
        frontier.record_confirmation('repeat', ORIGIN + path, 'again', repeat)
    if control is not None:
        frontier.record_confirmation('control', control_url(item.category, ORIGIN + path), 'control', control)
    return interpret(frontier)[0]


class OutcomeTests(unittest.TestCase):
    def test_personal_data_outcomes(self):
        person, missing = data(PERSON), data({}, 404)
        for repeat, control, expected in (
                (None, None, 'pending'), (person, None, 'pending'), (person, missing, 'reproduced_with_control'),
                (person, data({}, 401), 'reproduced_with_control'), (person, data({'id': 9}), 'reproduced_with_control'),
                (person, data({'lastName': 'Other', 'email': 'other@mailbox.test'}), 'generic_response'),
                (person, data({}, 429), 'reproduced_without_control'), (person, data({}, 500), 'reproduced_without_control'),
                (missing, missing, 'not_reproduced'), (data(PERSON, 401), missing, 'not_reproduced'),
                (data({}, 429), missing, 'unavailable'), (data({}, 503), missing, 'unavailable')):
            with self.subTest(expected=expected, repeat=repeat and repeat.status, control=control and control.status):
                item = outcome('/api/c/5', person, repeat, control)
                self.assertEqual(item.confirmation, expected)
        confirmed, rejected, passive = (outcome('/api/c/5', person, *rest) for rest in ((person, missing), (person, person), ()))
        self.assertGreater(confirmed.confidence, passive.confidence)
        self.assertLess(rejected.confidence, passive.confidence)
        self.assertEqual(confirmed.confirmation_job_ids, ('again', 'control'))
        self.assertEqual(confirmed.job_ids, ('map',))

    def test_errors_need_no_control_and_an_open_administrative_area_is_not_a_shell(self):
        error = reply('SQLSTATE[42000]: near', 500, 'text/plain')
        self.assertEqual(outcome('/e', error, error).confirmation, 'reproduced')
        self.assertEqual(outcome('/e', error, reply('fine')).confirmation, 'not_reproduced')
        jobs, users = reply('<form method=post>jobs</form>'), reply('<form method=post>users</form>')
        self.assertEqual(outcome('/admin/jobs', jobs, jobs, users).confirmation, 'reproduced_with_control')
        self.assertEqual(outcome('/admin/jobs', jobs, jobs, jobs).confirmation, 'generic_response')
        index = reply('<title>Index of /f</title>Parent Directory')
        self.assertEqual(outcome('/f', index, index, index).confirmation, 'generic_response')
        self.assertEqual(outcome('/f', index, index, reply('no', 404)).confirmation, 'reproduced_with_control')

    def test_risky_categories_are_never_requested_again(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/k.txt', 'a', reply(PRIVATE_KEY, kind='text/plain'))
        frontier.record(ORIGIN + '/l', 'b', reply('x', set_cookie='sessionid=a1'))
        frontier.record(ORIGIN + '/', 'c', reply('<a href="/o/5/delete">x</a>'))
        self.assertEqual({item.category for item in interpret(frontier)}, {'secret_exposure', 'session_cookie_flags', 'state_change_over_get'})
        self.assertEqual({item.confirmation for item in interpret(frontier)}, {'not_applicable'})
        self.assertEqual(outstanding(frontier), [])

    def test_only_the_strongest_candidates_are_tested_and_outcomes_do_not_change_that(self):
        frontier = Frontier([ORIGIN + '/'])
        for number in range(12):
            frontier.record(f'{ORIGIN}/a{number}x/c', f'j{number}', data(PERSON))
        asked = set()
        for _ in range(60):
            waiting = outstanding(frontier)
            if not waiting:
                break
            asked.update(waiting)
            for role, url in waiting:
                frontier.record_confirmation(role, url, 'r', data({}, 404) if role == 'control' else data({}, 404))
        self.assertEqual(len({url for role, url in asked if role == 'repeat'}), 6)

    def test_confirmation_receipts_do_not_extend_the_map(self):
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/api/c/5', 'j', data(PERSON))
        before = (set(frontier.queue), dict(frontier.known), dict(frontier.endpoints))
        frontier.record_confirmation('control', ORIGIN + ABSENT, 'k', reply('<a href="/planted">x</a>'))
        frontier.record_confirmation('repeat', 'http://198.51.100.9/x', 'l', data(PERSON))
        self.assertEqual((set(frontier.queue), dict(frontier.known), dict(frontier.endpoints)), before)
        self.assertNotIn(('repeat', 'http://198.51.100.9/x'), frontier.confirmations)


class ControlTests(unittest.TestCase):
    def test_controls_are_comparable_absent_safe_and_within_policy(self):
        scope = {'targets': ['192.0.2.10'], 'ports': [8080]}
        for category, path in (('anonymous_data_access', '/api/c/5'), ('anonymous_data_access', '/api/c/123456789012'),
                               ('anonymous_data_access', '/v/6f9619ff-8b86-4d01-b42d-00cf4fc964ff/x'), ('anonymous_data_access', '/t/8f14e45fceea167a'),
                               ('anonymous_data_access', '/f/aB3xK9qLmN0pQr5tUv'), ('anonymous_data_access', '/api/members'),
                               ('administrative_interface', '/admin/jobs'), ('administrative_interface', '/admin'), ('directory_listing', '/files/'),
                               ('anonymous_data_access', '/api/c/5?view=full')):
            with self.subTest(path=path):
                target = control_url(category, ORIGIN + path)
                self.assertNotEqual(target.rstrip('/'), (ORIGIN + path).split('?')[0].rstrip('/'))
                self.assertTrue(target.startswith(ORIGIN + '/'))
                self.assertEqual('?' in target, False)
                self.assertFalse(unsafe(target.removeprefix(ORIGIN)))
                for role in ROLES:
                    command = command_for(target, role)
                    self.assertEqual(validate_worker_command(command, scope).command, command)
                if '{id}' in template(path.split('?')[0]):
                    self.assertEqual(template(target.removeprefix(ORIGIN)), template(path.split('?')[0]))

    def test_an_object_named_in_the_query_gets_a_comparable_control(self):
        self.assertEqual(control_url('anonymous_data_access', ORIGIN + '/api/c?id=5'), ORIGIN + '/api/c?id=999999999')
        self.assertEqual(control_url('anonymous_data_access', ORIGIN + '/api/c?view=full'), ORIGIN + '/api/aria-control-c')
        command = command_for(ORIGIN + '/api/c?id=999999999', 'control')
        self.assertEqual(validate_worker_command(command, {'targets': ['192.0.2.10'], 'ports': [8080]}).command, command)
        person, other = data(PERSON), data({'id': 0})
        frontier = Frontier([ORIGIN + '/'])
        frontier.record(ORIGIN + '/api/c?id=5', 'map', person)
        frontier.record_confirmation('repeat', ORIGIN + '/api/c?id=5', 'r', person)
        self.assertEqual(outstanding(frontier), [('control', ORIGIN + '/api/c?id=999999999')])
        frontier.record_confirmation('control', ORIGIN + '/api/c?id=999999999', 'c', person)
        self.assertEqual(interpret(frontier)[0].confirmation, 'generic_response')
        frontier.record_confirmation('control', ORIGIN + '/api/c?id=999999999', 'c', other)
        self.assertEqual(interpret(frontier)[0].confirmation, 'reproduced_with_control')

    def test_the_role_is_bound_to_the_exact_command(self):
        url = ORIGIN + '/a?x=1'
        self.assertEqual({role_of(command_for(url, role), url) for role in ROLES}, set(ROLES))
        self.assertEqual(len({command_for(url, role) for role in ROLES}), 3)
        for other in (f'curl -s -S -i -m 11 {url}', f'curl -i {url}', command_for(ORIGIN + '/b')):
            self.assertIsNone(role_of(other, url))


class EngineTests(MappingCase):
    async def run_lab(self, site, steps=12, **lab):
        ingest = AsyncMock(side_effect=lambda sid, owner, scope, items: [item['endpoint'] for item in items])
        with self.lab(site, **lab) as found, patch.object(research_store, 'ingest_candidates', ingest):
            status = await self.map(steps)
        return found, status, ingest

    async def test_a_candidate_is_tested_after_mapping_and_recorded_with_its_receipts(self):
        lab, status, ingest = await self.run_lab(PROVEN)
        self.assertEqual(lab.sent[-2:], ['/api/c/5', ABSENT])
        self.assertEqual(lab.sent.count('/api/c/5'), 2)
        self.assertEqual((status['run_state'], status['model_calls']), ('completed', 0))
        self.assertEqual(status['candidates'][0]['confirmation'], 'reproduced_with_control')
        item = ingest.await_args.args[3][0]
        self.assertEqual(len(item['evidence']), 3)  # original, repeated and control receipt
        facts = {row['kind']: row['summary'] for row in self.reasoning_records[SID]['state']['observations'].values()}
        self.assertEqual(facts, {'http_response': 'HTTP 200 json', 'http_repeat': 'HTTP 200 json', 'http_control': 'HTTP 404 html'})
        self.assertNotIn(template(ABSENT), [path for path in status['surface']['absent_on_get']])

    async def test_generic_and_vanished_observations_are_shown_but_not_proposed(self):
        generic = {'/': html('/api/c/5'), '/api/c/5': PERSON_PAGE, ABSENT: PERSON_PAGE}
        lab, status, ingest = await self.run_lab(generic)
        self.assertEqual(status['candidates'][0]['confirmation'], 'generic_response')
        ingest.assert_not_awaited()
        self.assertEqual(status['candidate_record'], {})

    async def test_confirmation_needs_the_same_approval_and_can_be_refused(self):
        with self.lab(PROVEN, threshold='green_only') as lab, patch.object(research_store, 'ingest_candidates', AsyncMock(return_value=[])):
            engine = await self.start()
            for _ in range(5):
                await ApprovalTests.decide(self, engine, 'approve')
                await asyncio.sleep(0.02)
            command = await ApprovalTests.decide(self, engine, 'reject')
            status = await self.finish(engine)
        self.assertEqual(command, command_for(ORIGIN + '/api/c/5', 'repeat'))
        self.assertEqual((status['reason_code'], len(lab.sent)), ('human_rejected', 5))

    async def test_a_replaced_confirmation_is_not_asked_again(self):
        with self.lab(PROVEN, threshold='green_only') as lab, patch.object(research_store, 'ingest_candidates', AsyncMock(return_value=[])):
            engine = await self.start()
            for _ in range(5):
                await ApprovalTests.decide(self, engine, 'approve')
                await asyncio.sleep(0.02)
            await ApprovalTests.decide(self, engine, 'modify', f'curl -s -S -i -m 10 {ORIGIN}/elsewhere')
            status = await self.finish(engine)
        self.assertEqual(status['run_state'], 'completed')
        self.assertEqual(lab.sent.count('/api/c/5'), 1)
        self.assertEqual(status['candidates'][0]['confirmation'], 'unavailable')

    async def test_a_failed_control_leaves_the_candidate_without_one(self):
        lab, status, _ = await self.run_lab({**PROVEN, ABSENT: 28})
        self.assertEqual((status['run_state'], status['candidates'][0]['confirmation']), ('completed', 'reproduced_without_control'))
        self.assertEqual(lab.sent.count(ABSENT), 1)

    async def test_the_step_budget_also_limits_confirmation_and_the_next_run_continues(self):
        ingest = AsyncMock(side_effect=lambda sid, owner, scope, items: [item['endpoint'] for item in items])
        with self.lab(PROVEN) as lab, patch.object(research_store, 'ingest_candidates', ingest):
            first = await self.map(steps=5)
            self.assertEqual((first['reason_code'], first['candidates'][0]['confirmation']), ('step_budget_exhausted', 'pending'))
            ingest.assert_not_awaited()  # nothing is proposed before its control answered
            second = await self.map(steps=5)
        self.assertEqual(second['run_state'], 'completed')
        self.assertEqual(lab.sent[5:], ['/api/c/5', ABSENT])
        ingest.assert_awaited_once()

    async def test_a_later_run_reuses_confirmation_receipts(self):
        with self.lab(PROVEN) as lab, patch.object(research_store, 'ingest_candidates', AsyncMock(return_value=['h'])):
            first = await self.map()
            sent = list(lab.sent)
            second = await self.map()
        self.assertEqual(lab.sent, sent)
        self.assertEqual((second['run_state'], second['steps_taken']), ('completed', 0))
        self.assertEqual(second['candidates'], first['candidates'])

    async def test_restart_between_repeat_and_control_repeats_nothing(self):
        with self.lab(PROVEN, threshold='green_only') as lab, patch.object(research_store, 'ingest_candidates', AsyncMock(return_value=[])):
            engine = await self.start()
            for _ in range(6):
                await ApprovalTests.decide(self, engine, 'approve')
                await asyncio.sleep(0.02)
            for _ in range(200):
                if engine.get_pending_approvals(SID):
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(lab.sent.count('/api/c/5'), 2)
            await RecoveryTests.crash(self, engine, lab)
            engine = ae.AutonomousEngine()
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
            await ApprovalTests.decide(self, engine, 'approve')
            status = await self.finish(engine)
        self.assertEqual(lab.sent[6:], [ABSENT])
        self.assertEqual(status['candidates'][0]['confirmation'], 'reproduced_with_control')

    async def test_program_exclusions_apply_to_controls(self):
        scope = ScopeTests.program(self, exclusions=[ABSENT])
        ingest = AsyncMock(return_value=[])
        with self.lab(PROVEN, scope) as lab, patch.object(ae.AutonomousEngine, '_pace', AsyncMock()), \
                patch.object(research_store, 'ingest_candidates', ingest):
            status = await self.map()
        self.assertNotIn(ABSENT, lab.sent)
        self.assertEqual((status['run_state'], status['candidates'][0]['confirmation']), ('completed', 'reproduced_without_control'))

    async def test_scope_change_before_confirmation_stops_it(self):
        with self.lab(PROVEN) as lab, patch.object(research_store, 'ingest_candidates', AsyncMock(return_value=[])):
            async def narrow(url):
                if len(lab.sent) == 5:
                    lab.scope = {'targets': ['198.51.100.1'], 'ports': [8080]}
            lab.before = narrow
            status = await self.map()
        self.assertEqual((status['reason_code'], len(lab.sent)), ('scope_changed', 5))


if __name__ == '__main__':
    unittest.main()
