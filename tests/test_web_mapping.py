"""Web-mapping engine regressions: real gate, receipts and checkpoints; no network or model."""
import asyncio
import contextlib
import hashlib
import json
import shlex
import time
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from agents import autonomous_engine as ae
from config.settings import settings
from memory.autonomous_runs import RunStore, _payload_digest, build_checkpoint, validate_checkpoint
from memory.autonomous_runs import CheckpointIntegrityError
from memory.execution_authorization import ExecutionAuthorization
from memory.worker_jobs import WorkerJobs
from tests.support import OfflineCase
from tests.test_checkpoints import MemoryRunBackend

SID, OWNER, HOST, ORIGIN = 'mapping', 'alice', '192.0.2.10', 'http://192.0.2.10:8080'


def html(*links, extra=''):
    return 200, 'text/html', ''.join(f'<a href="{item}">x</a>' for item in links) + extra


class AuthStore:
    def __init__(self):
        self.rows = {}

    async def add(self, proposal):
        self.rows[proposal.id] = proposal

    async def get(self, action_id):
        return self.rows.get(action_id)

    async def transition(self, previous, updated):
        if self.rows.get(previous.id) != previous:
            return False
        self.rows[previous.id] = updated
        return True


class Lab:
    """A scripted target behind the worker boundary. `site` maps path -> reply or curl exit code."""

    def __init__(self, site, scope=None):
        self.site, self.sent, self.jobs, self.knowledge = dict(site), [], {}, {}
        self.scope = scope or {'targets': [HOST], 'ports': [8080]}
        self.auth, self.backend = AuthStore(), MemoryRunBackend()
        self.before, self.outage = None, False
        self.clock = time.time()

    async def get(self, job_id):
        return self.jobs.get(job_id)

    async def list(self, session_id=None):
        return [dict(job) for job in self.jobs.values()]

    async def status(self, job):
        if self.outage:
            raise httpx.ConnectError('worker is down')
        if job['job_id'] not in self.jobs or self.jobs[job['job_id']].get('expired'):
            raise RuntimeError('worker no longer holds this output')
        return dict(self.jobs[job['job_id']]['snapshot'])

    async def capabilities(self):
        return {'tools': ['curl', 'nmap']}

    async def context(self, user_id, session_id, **_):
        return {'owner_id': OWNER, 'scope': self.scope, 'target': HOST, 'auth_revision': 0, 'worker_epoch': 0,
                'scope_digest': hashlib.sha256(json.dumps(self.scope, sort_keys=True).encode()).hexdigest()}

    async def run_job(self, command, job_id):
        url = command.split()[-1].strip("'")
        self.sent.append(url.removeprefix(ORIGIN))
        if self.before:
            await self.before(url)
        reply = self.site.get(url.removeprefix(ORIGIN), (404, 'text/html', 'nope'))
        if isinstance(reply, int):
            code, out, err = reply, '', 'curl failed'
        else:
            status, kind, body = reply
            code, out, err = 0, f'HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\n\r\n{body}', ''
        self.clock += 1
        snapshot = {'stdout': out, 'stderr': err, 'exit_code': code, 'state': 'succeeded' if code == 0 else 'failed'}
        self.jobs[job_id] = {'job_id': job_id, 'session_id': SID, 'user_id': OWNER, 'state': snapshot['state'],
                             'exit_code': code, 'created_at': self.clock, 'scope': self.scope, 'snapshot': snapshot,
                             'output_hash': hashlib.sha256(out.encode()).hexdigest(),
                             'stderr_hash': hashlib.sha256(err.encode()).hexdigest()}
        return {**snapshot, 'job_id': job_id, 'status': snapshot['state']}

    async def restore_knowledge(self, *_, **__):
        return {'job_ids': list(self.knowledge), 'job_observations': {k: v[0] for k, v in self.knowledge.items()},
                'job_runs': {k: v[1] for k, v in self.knowledge.items()}}

    async def record(self, **row):
        self.knowledge[row['job_id']] = (row['observation'], row['run_id'])


class MappingCase(OfflineCase):
    @contextlib.contextmanager
    def lab(self, site, scope=None, threshold='green_orange'):
        lab = Lab(site, scope)

        class Gate(ExecutionAuthorization):
            async def _worker(self, command, session_id, timeout, *, job_id=None, user_id=None):
                return await lab.run_job(command, job_id)
        gate = Gate(store=lab.auth, context_loader=lab.context, rate_counter=AsyncMock(return_value=0), audit=AsyncMock())
        jobs = WorkerJobs(store=lab, client=lab, context_loader=lab.context)
        lab.planner = AsyncMock(side_effect=AssertionError('a model planner was called'))
        lab.preflight = AsyncMock(side_effect=AssertionError('a model preflight was made'))
        with patch.object(ae, 'execution_authorization', gate), patch.object(ae, 'worker_jobs', jobs), \
                patch.object(ae, 'run_store', RunStore(backend=lab.backend, jobs=lab)), \
                patch.multiple(ae.knowledge_store, restore=AsyncMock(side_effect=lab.restore_knowledge),
                               record_observation=AsyncMock(side_effect=lab.record)), \
                patch.object(ae.AutonomousEngine, '_write_decision_log', AsyncMock()), \
                patch.object(ae.AutonomousEngine, 'STEP_DELAY', 0), patch.object(settings, 'AUTO_RISK_THRESHOLD', threshold), \
                patch('agents.orchestrator_agent.orchestrator_agent.process', lab.planner), \
                patch('llm.pool_manager.pool_manager.planner_preflight', lab.preflight):
            yield lab

    async def start(self, steps=12, engine=None, target=HOST):
        engine = engine or ae.AutonomousEngine()
        self.assertEqual((await engine.start(SID, OWNER, goal='web_mapping', target=target, max_steps=steps)).get('status'), 'started')
        return engine

    async def finish(self, engine):
        task = engine._tasks.get(SID)
        if task:
            await asyncio.wait_for(task, 20)
        return engine.get_status(SID)

    async def map(self, steps=12):
        return await self.finish(await self.start(steps))

    async def pending_fixture_observation(self, engine: ae.AutonomousEngine) -> dict | None:
        async with asyncio.timeout(5):
            while True:
                pending = engine.get_pending_approvals(SID)
                if pending:
                    proposal, = pending
                    return proposal
                task = engine._tasks.get(SID)
                if not task or task.done():
                    return None
                await asyncio.sleep(0.01)

    def fixture_observation_url(self, path: str) -> str:
        if path.startswith('/'):
            return ORIGIN + path
        self.assertEqual(path, f'http://{HOST}:4711/')
        return path

    async def approve_fixture_proposal(self, engine: ae.AutonomousEngine, proposal: dict, expected_url: str) -> str:
        self.assertIsInstance(ae.worker_jobs.client, Lab)
        self.assertEqual(proposal['tool'], 'curl')
        self.assertEqual(shlex.split(proposal['command']), ['curl', '-s', '-S', '-i', '-m', '10', expected_url])
        action_id = proposal['action_id']
        result = await engine.provide_approval_decision(SID, action_id, 'approve', '', user_id=OWNER)
        self.assertEqual(result['status'], 'recorded')
        return action_id

    async def approve_fixture_observation(self, engine: ae.AutonomousEngine, path: str) -> str:
        proposal = await self.pending_fixture_observation(engine)
        self.assertIsNotNone(proposal, f'No approval was requested for {path}')
        return await self.approve_fixture_proposal(engine, proposal, self.fixture_observation_url(path))

    async def finish_fixture_observations(self, engine: ae.AutonomousEngine, *paths: str) -> dict:
        """Provide explicit mock decisions for listed, read-only fixture requests."""
        remaining = {self.fixture_observation_url(path) for path in paths}
        while (proposal := await self.pending_fixture_observation(engine)) is not None:
            url = shlex.split(proposal['command'])[-1]
            self.assertIn(url, remaining, 'Unexpected synthetic observation')
            await self.approve_fixture_proposal(engine, proposal, url)
            remaining.remove(url)
        status = await self.finish(engine)
        self.assertFalse(remaining, (remaining, status['reason_code']))
        return status

    async def map_fixture(self, *paths: str, steps: int = 12) -> dict:
        return await self.finish_fixture_observations(await self.start(steps), *paths)


SITE = {'/': html('/a', '/b', '/o/1', '/logout', 'http://198.51.100.7/x', 'http://192.0.2.10:9/y'), '/a': html('/c'),
        '/b': (403, 'text/html', 'no'), '/c': html(), '/o/1': (200, 'application/json', '{"next":"/o/2"}'),
        '/o/2': (200, 'application/json', '{}')}
SITE_OBSERVATIONS = ('/', '/a', '/b', '/c', '/o/1', '/o/2', '/robots.txt', '/sitemap.xml', '/openapi.json')


class LoopTests(MappingCase):
    async def test_maps_until_nothing_is_left_without_any_model_call(self):
        with self.lab(SITE) as lab:
            status = await self.map_fixture(*SITE_OBSERVATIONS)
        self.assertEqual((status['run_state'], status['reason_code'], status['model_calls']),
                         ('completed', 'required_observations_completed', 0))
        self.assertLessEqual({'/', '/a', '/b', '/c', '/o/1', '/o/2'}, set(lab.sent))
        self.assertEqual(len(lab.sent), len(set(lab.sent)))
        self.assertFalse([path for path in lab.sent if '://' in path or 'logout' in path])
        self.assertEqual(status['surface']['access_controlled'], ['/b'])
        self.assertEqual(status['surface']['object_references'], ['/o/{id}'])
        lab.planner.assert_not_awaited()
        lab.preflight.assert_not_awaited()
        self.assertLess(len(json.dumps(status['surface'])), 20000)

    async def test_a_failing_page_is_recorded_and_the_rest_is_still_mapped(self):
        with self.lab({**SITE, '/a': 28, '/b': 52}) as lab:
            status = await self.map_fixture(*(path for path in SITE_OBSERVATIONS if path != '/c'))
        self.assertEqual(status['run_state'], 'completed')
        self.assertIn('/o/2', lab.sent)
        self.assertEqual(lab.sent.count('/a'), 1)
        self.assertEqual(status['surface']['failed'], 2)
        self.assertEqual(len(status['settled_command_hashes']), 2)
        self.assertEqual(len(status['evidence_job_ids']), status['successful_steps'])

    async def test_consecutive_target_failures_stop_the_run(self):
        paths = [f'/p{n}x' for n in range(9)]
        with self.lab({'/': html(*paths), **dict.fromkeys(paths, 7)}) as lab, \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', *paths[:5])
        self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'target_unreachable'))
        self.assertEqual(len(lab.sent), 6)

    async def test_a_port_that_does_not_speak_http_does_not_end_the_run(self):
        scope = {'targets': [HOST], 'ports': [4711, 8080]}
        other_root = f'http://{HOST}:4711/'
        with self.lab(SITE, scope) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            lab.site[other_root] = 1  # The scripted port does not speak HTTP.
            paths = [path for path in SITE_OBSERVATIONS if path not in {'/robots.txt', '/sitemap.xml', '/openapi.json'}]
            status = await self.map_fixture(other_root, *paths)
        self.assertEqual(status['run_state'], 'completed')
        self.assertEqual([path for path in lab.sent if '4711' in path], ['http://192.0.2.10:4711/'])
        self.assertIn('/o/2', lab.sent)

    async def test_worker_faults_still_stop_immediately(self):
        for code in (-1, 2, 126, 127):
            with self.subTest(code=code), self.lab({'/': html('/a'), '/a': code}) as lab, \
                    patch('orchestrator.investigation_frontier.SEEDS', ()):
                status = await self.map_fixture('/', '/a')
                self.assertEqual((status['run_state'], status['reason_code']), ('failed', 'worker_exit_nonzero'))
                self.assertEqual(len(lab.sent), 2)

    async def test_step_budget_is_not_exceeded_and_is_reported(self):
        with self.lab({'/': html('/a'), '/a': html('/b'), '/b': html('/c')}) as lab, \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', '/a', '/b', steps=3)
        self.assertEqual((status['run_state'], status['reason_code'], len(lab.sent)), ('blocked', 'step_budget_exhausted', 3))
        self.assertGreater(status['surface']['pending'], 0)

    async def test_an_empty_or_unreachable_start_is_never_complete(self):
        paths = ('/', '/robots.txt', '/sitemap.xml', '/openapi.json')
        with self.lab(dict.fromkeys(paths, 7)) as lab:
            status = await self.map_fixture('/')
        self.assertEqual(status['run_state'], 'blocked')
        self.assertEqual(lab.sent, ['/'])
        self.assertFalse(status['completion']['complete'])

    async def test_existing_goals_still_need_their_own_planner_and_stop_on_failure(self):
        with self.lab(SITE) as lab:
            lab.preflight.side_effect = None
            lab.preflight.return_value = {'ready': True}
            lab.planner.side_effect = None
            lab.planner.return_value = {'commands': [{'command': f'curl -s -S -i -m 10 {ORIGIN}/a', 'tool': 'curl'}]}
            lab.site['/a'] = 28
            engine = ae.AutonomousEngine()
            with patch.object(ae.AutonomousEngine, '_specialist_context', AsyncMock(return_value={})):
                await engine.start(SID, OWNER, goal='http_check', target=HOST)
                status = await self.finish_fixture_observations(engine, '/a')
        self.assertEqual((status['run_state'], lab.sent), ('failed', ['/a']))


class ApprovalTests(MappingCase):
    async def decide(self, engine, decision, modified=''):
        for _ in range(400):
            pending = engine.get_pending_approvals(SID)
            if pending:
                await engine.provide_approval_decision(SID, pending[0]['action_id'], decision, modified, user_id=OWNER)
                return pending[0]['command']
            await asyncio.sleep(0.01)
        self.fail('no approval was requested')

    async def test_green_only_still_requires_a_human_for_every_get(self):
        with self.lab(SITE, threshold='green_only') as lab:
            engine = await self.start(steps=2)
            self.assertEqual(lab.sent, [])
            await self.decide(engine, 'approve')
            await self.decide(engine, 'reject')
            status = await self.finish(engine)
        self.assertEqual((status['run_state'], status['reason_code'], lab.sent), ('blocked', 'human_rejected', ['/']))

    async def test_a_replaced_command_is_recorded_and_the_original_is_not_proposed_again(self):
        with self.lab(SITE, threshold='green_only') as lab:
            engine = await self.start()
            await self.decide(engine, 'approve')
            original = await self.decide(engine, 'modify', f'curl -s -S -i -m 10 {ORIGIN}/c')
            later = []
            while engine._runs[SID].active:
                pending = engine.get_pending_approvals(SID)
                if pending:
                    later.append(pending[0]['command'])
                    await engine.provide_approval_decision(SID, pending[0]['action_id'], 'approve', '', user_id=OWNER)
                await asyncio.sleep(0.01)
            status = await self.finish(engine)
        self.assertEqual(status['run_state'], 'completed')
        self.assertGreater(len(later), 3)
        self.assertNotIn(original, later)  # the owner's replacement settled it for the whole run
        self.assertEqual(lab.sent[1], '/c')
        self.assertNotIn(original.split()[-1].removeprefix(ORIGIN), lab.sent)


    async def test_a_command_with_credentials_is_never_read_as_anonymous(self):
        # The owner replaces a proposal with an authenticated request: evidence, but not what a visitor sees.
        person = (200, 'application/json', json.dumps({'lastName': 'Martin', 'email': 'jo.martin@mailbox.test'}))
        with self.lab({'/': html('/api/c/5'), '/api/c/5': person}, threshold='green_only') as lab:
            engine = await self.start()
            await self.decide(engine, 'approve')
            original = await self.decide(engine, 'modify', f"curl -s -S -i -m 10 -H 'Authorization: Bearer t' {ORIGIN}/api/c/5")
            await asyncio.sleep(0.05)
            for _ in range(200):
                if engine.get_pending_approvals(SID):
                    break
                await asyncio.sleep(0.01)
            status = engine.get_status(SID)
            await engine.request_graceful_stop(SID, OWNER)
            await self.finish(engine)
        self.assertEqual(original.split()[-1], ORIGIN + '/api/c/5')
        self.assertEqual(lab.sent[1], '/api/c/5')
        self.assertEqual(status['candidates'], [])
        self.assertEqual(len(status['evidence_job_ids']), 2)
        self.assertNotIn('/api/c/{id}', [entry['path'] for entry in status['surface']['endpoints']])


class ScopeTests(MappingCase):
    def program(self, exclusions=(), path='/', interval=1):
        asset = lambda p: {'host': HOST, 'path': p, 'ports': [8080], 'schemes': ['http'], 'source_rule': 0}
        return {'targets': [HOST], 'ports': [8080], 'mode': 'bug_bounty', 'program_policy': {'state': 'active', 'rules': {
            'assets': [asset(path)], 'exclusions': [asset(item) for item in exclusions], 'third_party_exclusions': [],
            'automation': 'allowed', 'accounts_confirmed': True, 'prerequisites_confirmed': True, 'permission_confirmed': True,
            'eligible_classes': ['http_observation'], 'max_requests': 100, 'concurrency': 1, 'min_interval_seconds': interval,
            **{name + '_source_rule': 0 for name in ('automation', 'budget', 'accounts', 'prerequisites', 'classes', 'exclusions')}}}}

    async def test_bug_bounty_mapping_starts_and_keeps_to_the_program(self):
        with self.lab({**SITE, '/': html('/a', '/o/1', '/%61', '/b')}, self.program(exclusions=['/b'])) as lab, \
                patch.object(ae.AutonomousEngine, '_pace', AsyncMock()):
            status = await self.map_fixture(*(path for path in SITE_OBSERVATIONS if path != '/b'))
        self.assertEqual(status['run_state'], 'completed')
        self.assertIn('/o/2', lab.sent)
        self.assertNotIn('/b', lab.sent)
        self.assertEqual(status['surface']['denied'], 1)

    async def test_a_path_scoped_program_starts_and_stays_below_its_path(self):
        site = {'/shop': html('/shop/x', '/outside', '/shopping'), '/shop/x': html('/')}
        with self.lab(site, self.program(path='/shop')) as lab, patch.object(ae.AutonomousEngine, '_pace', AsyncMock()):
            status = await self.map_fixture('/shop', '/shop/x')
        self.assertEqual(lab.sent, ['/shop', '/shop/x'])
        self.assertEqual(status['run_state'], 'completed')

    async def test_prohibited_or_unreviewed_programs_cannot_start(self):
        for change in ({'automation': 'prohibited'}, {'permission_confirmed': False}):
            scope = self.program()
            scope['program_policy']['rules'].update(change)
            with self.subTest(change=change), self.lab(SITE, scope) as lab:
                with self.assertRaises(HTTPException) as denied:
                    await ae.AutonomousEngine().start(SID, OWNER, goal='web_mapping', target=HOST)
                self.assertEqual((denied.exception.status_code, lab.sent), (403, []))
        with self.lab(SITE, {'targets': [HOST], 'ports': [8080], 'mode': 'bug_bounty'}) as lab:
            with self.assertRaises(HTTPException):
                await ae.AutonomousEngine().start(SID, OWNER, goal='web_mapping', target=HOST)
            self.assertEqual(lab.sent, [])

    async def test_targets_outside_scope_cannot_start(self):
        for target in ('198.51.100.4', 'http://198.51.100.4/', 'ftp://192.0.2.10/'):
            with self.subTest(target=target), self.lab(SITE) as lab:
                with self.assertRaises(HTTPException):
                    await ae.AutonomousEngine().start(SID, OWNER, goal='web_mapping', target=target)
                self.assertEqual(lab.sent, [])

    async def test_program_pacing_waits_longer_than_the_reviewed_interval(self):
        engine, waits = ae.AutonomousEngine(), []
        state = ae.SessionRunState(SID, OWNER, 'web_mapping', HOST, 'expert')
        clock = [100.0]
        async def sleep(seconds):
            waits.append(seconds)
            clock[0] += seconds
        with patch.object(ae.AutonomousEngine, 'STEP_DELAY', 1.5), patch('agents.autonomous_engine.asyncio.sleep', sleep), \
                patch('agents.autonomous_engine.time.monotonic', lambda: clock[0]):
            await engine._pace(state, self.program(interval=7))
            self.assertGreater(sum(waits), 7)
            waits.clear()
            await engine._pace(state, {'targets': [HOST]})
            self.assertAlmostEqual(sum(waits), 1.5)
            waits.clear()
            state.stop_requested = True
            await engine._pace(state, self.program(interval=7))
            self.assertEqual(waits, [])

    async def test_scope_change_during_a_run_stops_dispatch(self):
        with self.lab({'/': html('/a'), '/a': html('/b')}) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            async def narrow(url):
                if url.endswith('/a'):
                    lab.scope = {'targets': ['198.51.100.1'], 'ports': [8080]}
            lab.before = narrow
            status = await self.map_fixture('/', '/a')
        self.assertEqual(lab.sent, ['/', '/a'])
        self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'scope_changed'))


class RecoveryTests(MappingCase):
    async def crash(self, engine, lab):
        task = engine._tasks[SID]
        engine._persist = AsyncMock()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await lab.backend.recover()

    async def test_restart_repeats_nothing_and_ends_with_the_same_map(self):
        site = {'/': html('/a'), '/a': html('/b'), '/b': 28}
        with patch('orchestrator.investigation_frontier.SEEDS', ()):
            with self.lab(site):
                complete = await self.map_fixture('/', '/a', '/b')
            with self.lab(site, threshold='green_only') as lab:
                engine = await self.start()
                await self.approve_fixture_observation(engine, '/')
                await self.approve_fixture_observation(engine, '/a')
                pending = await self.pending_fixture_observation(engine)
                self.assertIsNotNone(pending)
                before = list(lab.sent)
                await self.crash(engine, lab)
                engine = ae.AutonomousEngine()
                self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
                renewed = await self.pending_fixture_observation(engine)
                self.assertIsNotNone(renewed)
                self.assertNotEqual(renewed['action_id'], pending['action_id'])
                denied = await engine.provide_approval_decision(SID, pending['action_id'], 'approve', '', user_id=OWNER)
                self.assertEqual(denied['status'], 'error')
                self.assertEqual(lab.sent, before)
                await self.approve_fixture_proposal(engine, renewed, ORIGIN + '/b')
                status = await self.finish(engine)
        self.assertEqual(lab.sent, ['/', '/a', '/b'])
        self.assertEqual(status['run_state'], 'completed')
        for field in ('known', 'access_controlled', 'object_references', 'failed', 'requested'):
            self.assertEqual(status['surface'][field], complete['surface'][field], field)

    async def test_altered_receipts_and_missing_authorizations_fail_closed(self):
        def alter(lab):
            job = next(iter(lab.jobs.values()))
            job['snapshot'] = {**job['snapshot'], 'stdout': job['snapshot']['stdout'] + '<a href="/planted">x</a>'}
        def rebind(lab):
            # A receipt presented as the answer to another request.
            from dataclasses import replace
            job_id = next(iter(lab.jobs))
            lab.auth.rows[job_id] = replace(lab.auth.rows[job_id], command=f'curl -s -S -i -m 10 {ORIGIN}/planted')
        for name, tamper in (('output', alter), ('authorization', lambda lab: lab.auth.rows.clear()), ('rebound', rebind),
                             ('expired', lambda lab: next(iter(lab.jobs.values())).update(expired=True))):
            with self.subTest(name=name), self.lab({'/': html('/a'), '/a': html()}, threshold='green_only') as lab, \
                    patch('orchestrator.investigation_frontier.SEEDS', ()):
                engine = await self.start()
                await self.approve_fixture_observation(engine, '/')
                self.assertIsNotNone(await self.pending_fixture_observation(engine))
                await self.crash(engine, lab)
                sent = list(lab.sent)
                tamper(lab)
                engine = ae.AutonomousEngine()
                result = await engine.restore(SID, OWNER)
                if result['status'] == 'restored':
                    # A restore can present work again. No replay is authorized by the old decision.
                    await self.pending_fixture_observation(engine)
                    self.assertEqual(lab.sent, sent)
                    await engine.request_graceful_stop(SID, OWNER)
                    status = await self.finish(engine)
                else:
                    status = result
                self.assertNotEqual(status.get('run_state'), 'completed')
                self.assertEqual(lab.sent, sent)

    async def test_a_worker_outage_while_reading_receipts_is_resumable(self):
        with self.lab({'/': html('/a'), '/a': html('/b'), '/b': html()}) as lab, \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            async def fail(url):
                lab.outage = url.endswith('/a')
            lab.before = fail
            engine = await self.start()
            status = await self.finish_fixture_observations(engine, '/', '/a')
            sent = list(lab.sent)
            self.assertEqual((status['run_state'], status['reason_code'], sent[-1]), ('blocked', 'run_interrupted', '/a'))
            self.assertIn(status['reason_code'], ae.RESTORABLE_BLOCKED_REASONS)
            lab.outage, lab.before = False, None
            engine = ae.AutonomousEngine()
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
            status = await self.finish_fixture_observations(engine, '/b')
        self.assertEqual(status['run_state'], 'completed')
        self.assertEqual(len(lab.sent), len(set(lab.sent)))

    async def test_an_outage_at_the_start_of_a_new_run_repeats_nothing(self):
        with self.lab({'/': html('/a'), '/a': html()}) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            await self.map_fixture('/', '/a')
            sent = list(lab.sent)
            lab.outage = True
            blocked = await self.map()
            self.assertEqual((blocked['run_state'], blocked['reason_code']), ('blocked', 'run_interrupted'))
            lab.outage = False
            status = await self.map()
        self.assertEqual((lab.sent, status['run_state']), (sent, 'completed'))

    async def test_checkpoints_without_the_new_field_load_and_malformed_ones_do_not(self):
        with self.lab({'/': html('/b'), '/b': 28}) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            await self.map_fixture('/', '/b')
            row = (await lab.backend.latest(SID))
        checkpoint = build_checkpoint(row)
        self.assertEqual(len(validate_checkpoint(checkpoint)['settled_command_hashes']), 1)  # the failed /b
        old = {key: value for key, value in checkpoint.items() if key not in {'settled_command_hashes', 'digest'}}
        validate_checkpoint({**old, 'digest': _payload_digest(old)})
        for bad in (['x'], ['a' * 64, 'a' * 64], 'a' * 64, ['a' * 64] * 101, [1]):
            changed = {**{k: v for k, v in checkpoint.items() if k != 'digest'}, 'settled_command_hashes': bad}
            with self.subTest(bad=str(bad)[:20]), self.assertRaises(CheckpointIntegrityError):
                validate_checkpoint({**changed, 'digest': _payload_digest(changed)})


class ContinuationTests(MappingCase):
    async def test_the_next_run_continues_and_the_last_one_completes(self):
        paths = ['/', *(f'/docs/page-{n}' for n in range(15))]
        site = {path: html(next_path) for path, next_path in zip(paths, paths[1:])}
        site[paths[-1]] = html()
        with self.lab(site) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            states = []
            for offset in range(0, len(paths), 6):
                status = await self.map_fixture(*paths[offset:offset + 6], steps=6)
                states.append(status['reason_code'])
                if status['run_state'] == 'completed':
                    break
        self.assertEqual(len(lab.sent), len(set(lab.sent)))
        self.assertEqual(states[-1], 'required_observations_completed')
        self.assertEqual(set(states[:-1]), {'step_budget_exhausted'})
        self.assertGreater(status['surface']['prior_receipts'], 6)

    async def test_a_finished_map_completes_again_without_any_request(self):
        with self.lab({'/': html('/a'), '/a': html()}) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            await self.map_fixture('/', '/a')
            sent = list(lab.sent)
            status = await self.map()
        self.assertEqual((status['run_state'], lab.sent, status['steps_taken']), ('completed', sent, 0))

    async def test_stale_unreadable_and_altered_history_is_requested_again(self):
        def age(lab):
            for job in lab.jobs.values():
                job['created_at'] -= ae.PRIOR_EVIDENCE_SECONDS + 10
        def expire(lab):
            for job in lab.jobs.values():
                job['expired'] = True
        def alter(lab):
            for job in lab.jobs.values():
                job['snapshot'] = {**job['snapshot'], 'stdout': job['snapshot']['stdout'].replace('/a', '/planted')}
        site = {'/': html('/a'), '/a': html('/b', extra='<p>Archive index /a</p>'), '/b': html()}
        for change in (age, expire, alter):
            with self.subTest(change=change.__name__), self.lab(site) as lab, \
                    patch('orchestrator.investigation_frontier.SEEDS', ()):
                await self.map_fixture('/', '/a', '/b')
                first = list(lab.sent)
                change(lab)
                # Only the two pages whose stored output really changed lose their receipts.
                again = ['/', '/a'] if change is alter else sorted(first)
                status = await self.map_fixture(*again)
                self.assertEqual(sorted(lab.sent[len(first):]), again)
                self.assertNotIn('/planted', lab.sent)
                self.assertEqual(status['surface']['prior_receipts'], len(first) - len(again))

    async def test_malformed_history_rows_are_ignored(self):
        with self.lab(SITE) as lab:
            await self.map_fixture(*SITE_OBSERVATIONS)
            first = len(lab.sent)
            invalid_jobs = list(zip(lab.jobs.values(), ('yesterday', None, float('nan'), True, [], {})))
            for job, value in invalid_jobs:
                job['created_at'] = value
            status = await self.map_fixture(*lab.sent[:len(invalid_jobs)])
        self.assertEqual(status['run_state'], 'completed')
        self.assertEqual(len(lab.sent), first + 6)

    async def test_history_of_another_observation_or_command_shape_is_ignored(self):
        with self.lab(SITE) as lab:
            await self.map_fixture(*SITE_OBSERVATIONS)
            first = len(lab.sent)
            for job_id in lab.knowledge:
                lab.knowledge[job_id] = ('port_discovery', 'other-run')
            await self.map_fixture(*SITE_OBSERVATIONS)
            self.assertEqual(len(lab.sent), 2 * first)

    async def test_earlier_failures_are_retried_last_in_a_new_run(self):
        with self.lab({'/': html('/a'), '/a': 28, '/c': html()}) as lab, \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            await self.map_fixture('/', '/a')
            lab.sent.clear()
            lab.site['/a'] = html('/c')
            status = await self.map_fixture('/a', '/c')
        self.assertEqual(lab.sent, ['/a', '/c'])
        self.assertEqual(status['run_state'], 'completed')

    async def test_unavailable_history_blocks_before_any_request(self):
        with self.lab(SITE) as lab:
            engine = ae.AutonomousEngine()
            calls = [0]
            async def flaky(*_, **__):
                calls[0] += 1
                if calls[0] > 1:
                    raise RuntimeError('private-storage-detail')
                return {}
            with patch.object(ae.knowledge_store, 'restore', AsyncMock(side_effect=flaky)):
                await engine.start(SID, OWNER, goal='web_mapping', target=HOST)
                status = await self.finish(engine)
        self.assertEqual((status['run_state'], lab.sent), ('blocked', []))
        self.assertNotIn('private-storage-detail', json.dumps(status))


class BrowserTests(MappingCase):
    PAGES = {'/': (200, 'text/html', '<script src="/a.js"></script>'), '/a.js': (200, 'application/javascript', 'boot()'),
             '/rt/rows': (200, 'application/json', '{}')}

    def attempt(self, method, path):
        return {'method': method, 'url': ORIGIN + path, 'kind': 'fetch', 'trigger': 'load', 'page': ORIGIN + '/',
                'answered': False, 'fields': []}

    async def test_disabled_by_default(self):
        self.assertFalse(type(settings).model_fields['BROWSER_DISCOVERY_ENABLED'].default)
        observe = AsyncMock()
        with self.lab(self.PAGES), patch('orchestrator.browser_discovery.observe', observe), \
                patch.object(settings, 'BROWSER_DISCOVERY_ENABLED', False), patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', '/a.js')
        observe.assert_not_awaited()
        self.assertEqual(status['surface']['browser'], {})

    async def test_observed_requests_extend_the_map_and_nothing_else_is_sent(self):
        async def observe(pages, responses):
            self.assertEqual(pages, [ORIGIN + '/'])
            self.assertLessEqual(set(responses), {ORIGIN + path for path in ('/', '/a.js', '/rt/rows')})
            return {'engine': 'chromium', 'pages': {}, 'attempts': [self.attempt('GET', '/rt/rows'), self.attempt('DELETE', '/rt/rows')]}
        with self.lab(self.PAGES) as lab, patch('orchestrator.browser_discovery.observe', AsyncMock(side_effect=observe)) as called, \
                patch.object(settings, 'BROWSER_DISCOVERY_ENABLED', True), patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', '/a.js', '/rt/rows')
        self.assertIn('/rt/rows', lab.sent)
        self.assertEqual(status['surface']['actions'][0]['method'], 'DELETE')
        self.assertEqual(status['surface']['browser']['sent_requests'], 0)
        self.assertLessEqual(called.await_count, ae.MAX_BROWSER_RENDERS)
        self.assertEqual(status['run_state'], 'completed')

    async def test_rendering_input_is_bounded(self):
        seen = []
        async def observe(pages, responses):
            seen.append(sum(len(item['body']) for item in responses.values()))
            return {'engine': 'chromium', 'pages': {}, 'attempts': []}
        with self.lab(self.PAGES), patch('orchestrator.browser_discovery.observe', AsyncMock(side_effect=observe)), \
                patch.object(settings, 'BROWSER_DISCOVERY_ENABLED', True), patch.object(ae, 'MAX_RENDER_CHARACTERS', 30), \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            await self.map_fixture('/', '/a.js')
        self.assertTrue(seen)
        self.assertLessEqual(max(seen), 30)

    async def test_an_unavailable_sandbox_is_reported_and_mapping_continues(self):
        from orchestrator.browser_discovery import BrowserUnavailable
        observe = AsyncMock(side_effect=BrowserUnavailable('sandbox_unavailable'))
        with self.lab(self.PAGES), patch('orchestrator.browser_discovery.observe', observe), \
                patch.object(settings, 'BROWSER_DISCOVERY_ENABLED', True), patch('orchestrator.investigation_frontier.SEEDS', ()):
            status = await self.map_fixture('/', '/a.js')
        self.assertEqual(status['run_state'], 'completed')
        self.assertEqual(status['surface']['browser'], {'status': 'unavailable', 'reason': 'sandbox_unavailable'})
        observe.assert_awaited_once()

    async def test_renderer_output_is_validated(self):
        from orchestrator.browser_discovery import BrowserUnavailable, validate
        page = ORIGIN + '/'
        good = self.attempt('GET', '/x')
        bad = [{**good, 'method': 'TRACE'}, {**good, 'url': 'x' * 3000}, {**good, 'trigger': 'other'}, {**good, 'page': 'http://other/'},
               {**good, 'fields': 'a'}, {**good, 'kind': 5}, 'text', None]
        result = validate({'attempts': [good, *bad, {**good, 'fields': ['ok', 'bad name', 7]}], 'pages': []}, [page])
        self.assertEqual([item['fields'] for item in result['attempts']], [[], ['ok']])
        self.assertEqual(result['pages'], {page: 'missing'})
        for raw in (None, [], {'attempts': {}, 'pages': []}, {'attempts': []}):
            with self.assertRaises(BrowserUnavailable):
                validate(raw, [page])

    async def test_no_sandbox_means_no_rendering(self):
        from orchestrator import browser_discovery
        with patch.object(browser_discovery.shutil, 'which', return_value=None), self.assertRaises(browser_discovery.BrowserUnavailable) as refused:
            await browser_discovery.observe([ORIGIN + '/'], {})
        self.assertEqual(refused.exception.code, 'sandbox_unavailable')
        command = ' '.join(browser_discovery.sandbox_command()) if browser_discovery.shutil.which('bwrap') and browser_discovery.browsers_path().is_dir() else ''
        if command:
            for required in ('--unshare-all', '--clearenv', '--die-with-parent', '--cap-drop ALL', '--tmpfs /tmp'):
                self.assertIn(required, command)
            self.assertNotIn('--share-net', command)
