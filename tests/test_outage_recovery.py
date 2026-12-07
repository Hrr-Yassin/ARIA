"""Outages of storage or worker must not leave work stuck, repeated or misreported. Offline."""
import asyncio
import contextlib
import copy
import time
import uuid
from unittest.mock import AsyncMock, patch

import httpx
from asyncpg.exceptions import AdminShutdownError, CannotConnectNowError, ConnectionDoesNotExistError, InternalClientError, UniqueViolationError
from fastapi import HTTPException
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout

from agents import autonomous_engine as ae
from memory.autonomous_runs import CheckpointConflict
from memory.worker_jobs import TERMINAL, WorkerJobs
from tests.support import OfflineCase
from tests.test_checkpoints import MemoryRunBackend
from tests.test_p1_workers import MemoryJobs, MockWorker
from tests.test_web_mapping import OWNER, SID, SITE, MappingCase, html


class Storage(MemoryRunBackend):
    """The run table behind a database that can be switched off; keeps the SQL rule that one run is active.

    `trip` sees each save and switches the database off at a chosen moment, before that save is written.
    """

    def __init__(self):
        super().__init__()
        self.down, self.trip = False, None

    def check(self):
        if self.down:
            raise ConnectionRefusedError('database is restarting')

    async def save(self, snapshot):
        if self.trip and self.trip(snapshot):
            self.down, self.trip = True, None
        self.check()
        rows = self._ordered(snapshot['session_id'])
        if snapshot['run_id'] not in self.rows and rows and rows[0]['snapshot'].get('active'):
            raise CheckpointConflict('Another run is active', code='run_active')
        await super().save(snapshot)

    async def claim_restore(self, *args, **kwargs):
        self.check()
        return await super().claim_restore(*args, **kwargs)


def awaiting_first_approval(snapshot):
    return snapshot['run_state'] == 'awaiting_approval' and snapshot['successful_steps'] == 0


class StorageOutageTests(MappingCase):
    def lab(self, site, trip=None):
        lab = super().lab(site)

        @contextlib.contextmanager
        def prepared():
            with lab as ready:
                ready.backend.__class__ = Storage
                ready.backend.down, ready.backend.trip = False, trip
                yield ready
        return prepared()

    async def settled(self, engine):
        for _ in range(300):
            if not engine._unsaved:
                return
            await asyncio.sleep(0.01)
        self.fail('the final state was never saved')

    async def reject_pending_and_finish(self, engine, superseded=None):
        async with asyncio.timeout(3):
            while not (pending := engine.get_pending_approvals(SID)):
                await asyncio.sleep(0.01)
        self.assertEqual(len(pending), 1)
        if superseded is not None:
            self.assertNotEqual(pending[0]['action_id'], superseded)
            stale = await engine.provide_approval_decision(SID, superseded, 'reject', '', user_id=OWNER)
            self.assertEqual(stale['status'], 'error')
        result = await engine.provide_approval_decision(SID, pending[0]['action_id'], 'reject', '', user_id=OWNER)
        self.assertEqual(result['status'], 'recorded')
        status = await self.finish(engine)
        self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'human_rejected'))

    async def test_a_run_that_ends_during_an_outage_is_saved_when_storage_returns(self):
        with self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 0.01):
            engine = await self.start()
            status = await self.finish(engine)
            self.assertEqual((status['active'], status['run_state'], status['reason_code']), (False, 'blocked', 'run_interrupted'))
            self.assertTrue((await lab.backend.latest(SID))['active'], 'the durable record could not know yet')
            await asyncio.sleep(0.05)
            self.assertIn(SID, engine._unsaved, 'it keeps trying while storage is away')
            lab.backend.down = False
            await self.settled(engine)
            saved = await lab.backend.latest(SID)
            self.assertEqual((saved['active'], saved['run_state'], saved['reason_code']), (False, 'blocked', 'run_interrupted'))
            original = next(iter(lab.auth.rows))
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
            await self.reject_pending_and_finish(engine, superseded=original)
        self.assertEqual(lab.sent, [])

    async def test_start_and_restore_settle_the_old_run_first(self):
        for action in ('start', 'restore'):
            with self.subTest(action=action), self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 600):
                engine = await self.start()
                await self.finish(engine)
                arguments = {'goal': 'web_mapping', 'target': '192.0.2.10'} if action == 'start' else {}
                with self.assertRaises(ConnectionRefusedError):
                    await getattr(engine, action)(SID, OWNER, **arguments)
                self.assertIn(SID, engine._unsaved, 'a failed attempt keeps the final state')
                lab.backend.down = False
                answer = await getattr(engine, action)(SID, OWNER, **arguments)
                self.assertEqual((answer['status'], engine._unsaved), ({'start': 'started', 'restore': 'restored'}[action], {}))
                await self.reject_pending_and_finish(engine)
                self.assertEqual(lab.sent, [])
                await engine.shutdown()

    async def test_without_the_retained_state_the_engagement_would_stay_stuck(self):
        """The defect this repairs: the durable record says active, and nobody is left to change it."""
        with self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae.AutonomousEngine, '_retain_final', lambda *_: None):
            engine = await self.start()
            await self.finish(engine)
            lab.backend.down = False
            with self.assertRaises(CheckpointConflict):
                await engine.start(SID, OWNER, goal='web_mapping', target='192.0.2.10')
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'already_running')
            self.assertEqual(lab.sent, [])

    async def test_an_outage_during_a_request_stays_uncertain_and_is_not_resumed(self):
        with self.lab({'/': html('/b'), '/b': html()}) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 600):
            async def during(url):
                if url.endswith('/b'):
                    lab.backend.down = True
                    raise ConnectionResetError('job store went away')
            lab.before = during
            engine = await self.start()
            await self.approve_fixture_observation(engine, '/')
            await self.approve_fixture_observation(engine, '/b')
            status = await self.finish(engine)
            self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'worker_outcome_unreconciled'))
            lab.backend.down, lab.before = False, None
            restored = await engine.restore(SID, OWNER)
            self.assertEqual((restored['status'], restored['reason_code']), ('rejected', 'checkpoint_state'))
            await engine.shutdown()
        self.assertEqual(lab.sent.count('/b'), 1, 'an uncertain request is never repeated by itself')

    async def test_an_outage_after_the_result_was_recorded_is_resumable(self):
        def recorded(snapshot):
            return snapshot['run_state'] == 'executing' and snapshot['last_action_id'] in snapshot['evidence_job_ids'] and snapshot['successful_steps'] >= 2
        site = {'/': html('/b'), '/b': html('/c'), '/c': html()}
        with self.lab(site, recorded) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 600), \
                patch('orchestrator.investigation_frontier.SEEDS', ()):
            engine = await self.start()
            await self.approve_fixture_observation(engine, '/')
            await self.approve_fixture_observation(engine, '/b')
            self.assertEqual((await self.finish(engine))['reason_code'], 'run_interrupted')
            lab.backend.down = False
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
            await self.approve_fixture_observation(engine, '/c')
            self.assertEqual((await self.finish(engine))['run_state'], 'completed')
        self.assertEqual(lab.sent, ['/', '/b', '/c'])

    async def test_the_authorization_gate_keeps_its_own_reason_and_the_end_is_still_saved(self):
        with self.lab(SITE) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 0.01):
            engine = await self.start()

            async def failing(*_args, **_kwargs):
                lab.backend.down = True
                raise HTTPException(503, 'Authorization storage unavailable')
            with patch.object(ae.execution_authorization, '_context', failing):
                status = await self.finish(engine)
            self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'authorization_storage_unavailable'))
            lab.backend.down = False
            await self.settled(engine)
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'rejected', 'the gate decides; a person starts again')
            await self.reject_pending_and_finish(await self.start(engine=engine))
        self.assertEqual(lab.sent, [])

    async def test_another_writer_wins_over_a_late_final_save(self):
        with self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 0.01):
            engine = await self.start()
            await self.finish(engine)
            lab.backend.save = AsyncMock(side_effect=CheckpointConflict('Checkpoint writer was fenced by recovery', code='checkpoint_stale'))
            await self.settled(engine)
            await asyncio.sleep(0.05)
            self.assertEqual(lab.backend.save.await_count, 1)
            self.assertEqual(lab.sent, [])

    async def test_subscribers_learn_the_end_once_it_is_durable_and_shutdown_stops_waiting(self):
        with self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 0.01):
            engine = await self.start()
            queue = asyncio.Queue(maxsize=200)
            engine._runs[SID].subscribers.add(queue)
            await self.finish(engine)
            events = [queue.get_nowait() for _ in range(queue.qsize())]
            self.assertNotIn('blocked', {event['run_state'] for event in events}, 'never announced before it is durable')
            lab.backend.down = False
            final = await asyncio.wait_for(queue.get(), 5)
            self.assertEqual((final['type'], final['run_state']), ('auto_complete', 'blocked'))
            lab.backend.down = True
            engine._retain_final(engine._runs[SID])
            savings = [saving for _, saving in engine._unsaved.values()]
            await asyncio.wait_for(engine.shutdown(), 5)
            self.assertTrue(savings and all(saving.done() for saving in savings))
            self.assertEqual(lab.sent, [])

    async def test_an_ordinary_error_is_still_a_failed_run(self):
        with self.lab(SITE) as lab, patch.object(ae.AutonomousEngine, '_plan_next_step', side_effect=KeyError('a defect')):
            status = await self.map()
        self.assertEqual((status['run_state'], status['reason_code']), ('failed', 'run_error'))
        self.assertEqual(lab.sent, [])

    async def test_a_stop_already_decided_keeps_its_own_reason(self):
        state = ae.SessionRunState(SID, OWNER, 'web_mapping', '192.0.2.10', 'expert')
        state.run_state, state.reason_code = 'blocked', 'knowledge_persist_failed'
        ae.AutonomousEngine._storage_interrupted(state)
        self.assertEqual((state.run_state, state.reason_code), ('blocked', 'knowledge_persist_failed'))

    async def test_the_owners_stop_outlives_an_outage(self):
        for run_state, stopped, paused, expected in (
                ('planning', True, False, 'cancelled'), ('cancelling', True, False, 'cancelled'), ('executing', True, False, 'cancelled'),
                ('planning', True, True, 'run_interrupted'), ('executing', True, True, 'worker_outcome_unreconciled'), ('planning', False, False, 'run_interrupted')):
            with self.subTest(run_state=run_state, stopped=stopped, paused=paused):
                state = ae.SessionRunState(SID, OWNER, 'web_mapping', '192.0.2.10', 'expert')
                state.run_state, state.stop_requested, state.pause_requested, state.last_action_id = run_state, stopped, paused, 'unrecorded'
                ae.AutonomousEngine._storage_interrupted(state)
                self.assertEqual((state.run_state, state.reason_code), ('blocked', expected))

    async def test_a_run_cancelled_during_an_outage_cannot_be_restored(self):
        with self.lab(SITE, awaiting_first_approval) as lab, patch.object(ae, 'FINAL_SAVE_SECONDS', 600):
            engine = await self.start()
            trip = lab.backend.trip

            def stop_then_trip(snapshot):
                if trip(snapshot):
                    engine._runs[SID].stop_requested = True
                    return True
                return False
            lab.backend.trip = stop_then_trip
            self.assertEqual((await self.finish(engine))['reason_code'], 'cancelled')
            lab.backend.down = False
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'rejected')
            await engine.shutdown()
            self.assertEqual(lab.sent, [])

    def test_only_unreachable_storage_counts_as_an_outage(self):
        def chained(kind, cause):
            orig = Exception('adapted')
            orig.__cause__ = cause
            return kind('select', {}, orig)
        for exc in (ConnectionRefusedError(), ConnectionResetError(), PoolTimeout(), CannotConnectNowError('starting up'), AdminShutdownError('shutdown'),
                    ConnectionDoesNotExistError('gone'), InternalClientError('another operation (2) is in progress'), chained(DBAPIError, AdminShutdownError('shutdown')), chained(DBAPIError, CannotConnectNowError('x')),
                    OperationalError('select', {}, Exception()), DBAPIError('select', {}, Exception(), connection_invalidated=True)):
            self.assertTrue(ae.storage_unavailable(exc), repr(exc))
        for exc in (KeyError('x'), ValueError(), TimeoutError(), FileNotFoundError(), chained(IntegrityError, UniqueViolationError('dup')),
                    chained(DBAPIError, None), RuntimeError(), CheckpointConflict('x')):
            self.assertFalse(ae.storage_unavailable(exc), repr(exc))


class Open(MemoryJobs):
    async def unsettled(self):
        return [copy.deepcopy(job) for job in self.rows.values() if job['state'] not in TERMINAL]


class ReconciliationTests(OfflineCase):
    URL = 'http://worker.invalid'

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.enterContext(patch('memory.worker_jobs.settings.KALI_AGENT_URL', self.URL))
        self.enterContext(patch('memory.worker_jobs.settings.KALI_WORKER_PROTOCOL', 'jobs-v1'))
        self.store, self.worker = Open(), MockWorker()
        self.worker.capabilities = AsyncMock(return_value={'tools': ['curl']})
        self.worker.submit = AsyncMock(side_effect=AssertionError('reconciliation must never submit'))
        self.worker.status = AsyncMock(side_effect=AssertionError('reconciliation must never drive a job'))
        self.jobs = WorkerJobs(self.store, self.worker, AsyncMock(return_value={'owner_id': 'alice'}))

    def job(self, state, deadline=60, **changes):
        identity = str(uuid.uuid4())
        self.store.rows[identity] = {'job_id': identity, 'session_id': 'a', 'user_id': 'alice', 'state': state, 'endpoint': self.URL, 'protocol': 'jobs-v1',
                                     'deadline': time.time() + deadline, 'scope': {}, 'cancel_requested': state != 'running', 'revision': 0, **changes}
        return identity

    async def test_unknown_outcomes_settle_when_the_worker_returns(self):
        first, second = self.job('unknown'), self.job('cancel_requested')
        self.worker.capabilities.side_effect = httpx.ConnectError('away')
        before = copy.deepcopy(self.store.rows)
        with self.assertRaises(httpx.ConnectError):
            await self.jobs.reconcile()
        self.assertEqual((self.store.rows, self.worker.cancels), (before, 0), 'nothing is written while the worker is away')
        with self.assertRaises(HTTPException):
            await self.store.create({'job_id': 'next', 'session_id': 'a'})
        self.worker.capabilities.side_effect = None
        self.assertEqual(await self.jobs.reconcile(), 0)
        self.assertEqual({self.store.rows[item]['state'] for item in (first, second)}, {'cancelled'})

    async def test_an_outcome_the_worker_recorded_is_kept(self):
        identity = self.job('unknown')
        self.worker.cancel = AsyncMock(return_value={'job_id': identity, 'session_id': 'a', 'state': 'succeeded', 'exit_code': 0, 'stdout': 'done'})
        await self.jobs.reconcile()
        row = self.store.rows[identity]
        self.assertEqual((row['state'], row['exit_code'], len(row['output_hash'])), ('succeeded', 0, 64))

    async def test_a_job_that_may_still_be_driven_is_left_alone(self):
        live = [self.job(state) for state in ('prepared', 'dispatching', 'queued', 'running')]
        late = [self.job(state, deadline=-55) for state in ('prepared', 'dispatching', 'queued', 'running')]
        for identity in (*live, *late):
            self.store.rows[identity]['cancel_requested'] = False
        before = copy.deepcopy(self.store.rows)
        self.assertEqual(await self.jobs.reconcile(), 8)
        self.assertEqual((self.store.rows, self.worker.cancels), (before, 0))

    async def test_an_orphan_is_cancelled_long_after_its_deadline(self):
        orphans = [self.job(state, deadline=-65) for state in ('dispatching', 'queued', 'running')]
        never_sent = self.job('prepared', deadline=-65)
        self.assertEqual(await self.jobs.reconcile(), 0)
        self.assertEqual({self.store.rows[item]['state'] for item in (*orphans, never_sent)}, {'cancelled'})
        self.assertEqual(self.worker.cancels, 3, 'a job that was never sent needs no worker call')
        self.worker.capabilities.side_effect = httpx.ConnectError('away')
        never_sent = self.job('prepared', deadline=-65)
        self.assertEqual((await self.jobs.reconcile(), self.store.rows[never_sent]['state']), (0, 'cancelled'))

    async def test_jobs_this_worker_cannot_answer_for_stay_unknown(self):
        other, legacy = self.job('unknown', endpoint='http://old.invalid'), self.job('unknown', protocol='legacy-execute')
        self.assertEqual(await self.jobs.reconcile(), 0)
        self.assertEqual([self.store.rows[item]['state'] for item in (other, legacy)], ['unknown', 'unknown'])
        self.assertEqual((self.worker.cancels, self.worker.capabilities.await_count), (0, 0))

    async def test_an_unconfirmed_cancellation_remains_open(self):
        identity = self.job('unknown')
        self.worker.ack = False
        self.assertEqual(await self.jobs.reconcile(), 1)
        self.assertEqual(self.store.rows[identity]['state'], 'unknown')

    async def test_the_loop_retries_until_settled_and_then_rests(self):
        identity, calls = self.job('unknown'), []
        self.worker.capabilities.side_effect = [httpx.ConnectError('away'), httpx.ConnectError('away'), {'tools': ['curl']}]
        unsettled = self.store.unsettled

        async def counted():
            calls.append(len(calls))
            return await unsettled()
        self.store.unsettled = counted
        task = asyncio.create_task(self.jobs.reconcile_loop(0.01))
        while self.store.rows[identity]['state'] != 'cancelled':
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        self.assertEqual(len(calls), 3, 'no polling once nothing is open')
        self.job('unknown')
        self.jobs.recheck = True
        self.worker.capabilities.side_effect = None
        while any(job['state'] == 'unknown' for job in self.store.rows.values()):
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def test_the_loop_survives_storage_failures_and_a_mark_made_meanwhile(self):
        identity = self.job('unknown')
        unsettled, failures = self.store.unsettled, [OperationalError('select', {}, Exception())]

        async def flaky():
            if failures:
                raise failures.pop()
            self.jobs.recheck = True  # A request failed while this pass was reading.
            return await unsettled()
        self.store.unsettled = flaky
        task = asyncio.create_task(self.jobs.reconcile_loop(0.01))
        while self.store.rows[identity]['state'] != 'cancelled':
            await asyncio.sleep(0.01)
        self.assertTrue(self.jobs.recheck)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def test_a_failed_request_asks_for_a_recheck(self):
        self.jobs.recheck = False
        self.worker.capabilities.side_effect = httpx.ConnectError('away')
        with self.assertRaises(HTTPException):
            await self.jobs.execute('j1', 'alice', 'a', 'curl http://192.0.2.1/', 10)
        self.assertTrue(self.jobs.recheck)


class DispatchCertaintyTests(OfflineCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.enterContext(patch('memory.worker_jobs.settings.KALI_AGENT_URL', 'http://worker.invalid'))
        self.enterContext(patch('memory.worker_jobs.settings.KALI_WORKER_PROTOCOL', 'jobs-v1'))
        self.store, self.worker = Open(), MockWorker()
        self.jobs = WorkerJobs(self.store, self.worker, AsyncMock(return_value={'owner_id': 'alice'}))

    async def run_job(self):
        with self.assertRaises(HTTPException) as caught:
            await self.jobs.execute('j1', 'alice', 'a', 'inert http://192.0.2.1/', 10)
        return caught.exception

    async def test_an_outage_before_dispatch_is_not_an_unknown_outcome(self):
        response = httpx.Response(503, request=httpx.Request('GET', 'http://worker.invalid/capabilities'))
        for failure in (httpx.ConnectError('away'), httpx.HTTPStatusError('unhealthy', request=response.request, response=response)):
            with self.subTest(failure=type(failure).__name__):
                self.store.rows.clear()
                self.worker.capabilities = AsyncMock(side_effect=failure)
                error = await self.run_job()
                from orchestrator.blockers import http_blocker
                self.assertEqual((error.status_code, http_blocker(error)['reason_code']), (503, 'worker_unavailable'))
                self.assertEqual((self.store.rows['j1']['state'], self.worker.submits, self.worker.cancels), ('cancelled', 0, 0))

    async def test_an_outage_after_dispatch_stays_unknown(self):
        from orchestrator.blockers import http_blocker
        self.worker.ack = False
        for failure in (httpx.ReadError('gone'), httpx.ConnectError('gone')):
            with self.subTest(failure=type(failure).__name__):
                self.store.rows.clear()
                self.worker.submit = AsyncMock(side_effect=failure)
                error = await self.run_job()
                self.assertEqual((error.status_code, http_blocker(error)['reason_code']), (502, 'worker_outcome_unreconciled'))
                self.assertEqual(self.store.rows['j1']['state'], 'unknown')

    async def test_a_program_engagement_still_stops_after_a_worker_overload_answer(self):
        response = httpx.Response(503, request=httpx.Request('GET', 'http://worker.invalid/capabilities'))
        self.jobs.context_loader = AsyncMock(return_value={'owner_id': 'alice', 'scope': {'program_policy': {'state': 'active'}}})
        self.worker.capabilities = AsyncMock(side_effect=httpx.HTTPStatusError('busy', request=response.request, response=response))
        await self.run_job()
        self.assertTrue(self.store.rows['j1']['overloaded'])

    async def test_a_run_blocked_before_dispatch_can_be_restored_and_one_that_never_started_cannot(self):
        from memory.autonomous_runs import RESTORABLE_BLOCKED_REASONS
        self.assertIn('worker_unavailable', RESTORABLE_BLOCKED_REASONS)
        self.assertNotIn('worker_outcome_unreconciled', RESTORABLE_BLOCKED_REASONS)


class WorkerOutageMappingTests(MappingCase):
    async def test_mapping_continues_after_the_worker_was_away_before_a_dispatch(self):
        with self.lab({'/': html('/b'), '/b': html()}) as lab, patch('orchestrator.investigation_frontier.SEEDS', ()):
            async def away(url):
                if url.endswith('/b') and not lab.outage:
                    lab.outage = True
                    raise HTTPException(503, 'Worker is unavailable; nothing was dispatched')
            lab.before = away
            engine = await self.start()
            await self.approve_fixture_observation(engine, '/')
            before_outage = await self.approve_fixture_observation(engine, '/b')
            status = await self.finish(engine)
            self.assertEqual((status['run_state'], status['reason_code']), ('blocked', 'worker_unavailable'))
            lab.before, lab.outage = None, False
            lab.sent.remove('/b')  # The lab records the attempt; the worker never received it.
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'restored')
            after_outage = await self.approve_fixture_observation(engine, '/b')
            self.assertNotEqual(before_outage, after_outage)
            self.assertEqual((await self.finish(engine))['run_state'], 'completed')
        self.assertEqual(lab.sent, ['/', '/b'])

    async def test_a_start_that_never_reached_the_worker_is_not_restorable(self):
        with self.lab({'/': html()}) as lab:
            lab.capabilities = AsyncMock(side_effect=httpx.ConnectError('away'))
            with patch.object(ae.worker_jobs, 'client', lab):
                engine = ae.AutonomousEngine()
                status = await engine.start(SID, OWNER, goal='web_mapping', target='192.0.2.10', max_steps=5)
            self.assertEqual(status['reason_code'], 'worker_unavailable')
            self.assertEqual((await engine.restore(SID, OWNER))['status'], 'rejected')
        self.assertEqual(lab.sent, [])
