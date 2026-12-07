"""Acceptance for saved evidence reevaluation on disposable PostgreSQL."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from time import perf_counter
import unittest
import uuid
from unittest.mock import AsyncMock, patch


@unittest.skipUnless(os.environ.get('ARIA_INTEGRATION') == '1', 'requires disposable PostgreSQL')
class EvidenceReevaluationPostgres(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        from sqlalchemy.engine import make_url

        if not (make_url(os.environ['DATABASE_URL']).database or '').endswith('_test'):
            raise RuntimeError('Disposable *_test database required')
        subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], check=True)

    async def test_automatic_candidate_is_atomic_and_recovers(self):
        import base64
        from datetime import datetime, timedelta, timezone

        from fastapi import HTTPException
        from memory.burp_community import inspect_pair
        from memory.database_models import ChatLog, PentestSession, User, async_session, engine
        from memory.mission_cognition import (
            Context, Discussion, MissionCognition, Objective, PrepareReviewPlan, ReviewDecision, ReviseObjective, UpdateContext,
        )
        from memory.team_tasks import ConflictDisposition, EvidenceInput, TeamStore
        from security.credentials import hash_password
        from security.encryption import evidence_cipher

        await engine.dispose()
        self.addAsyncCleanup(engine.dispose)
        owner, other, sid = (str(uuid.uuid4()) for _ in range(3))
        scope = {'targets': ['192.0.2.1'], 'ports': [80]}
        sources = [str(uuid.uuid4()) for _ in range(3)]
        request = base64.b64encode(b'GET /fixture?item=one&item=two HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n').decode()
        password = os.environ.get('ARIA_CONFLICT_BROWSER_PASSWORD')
        password_hash = hash_password(password) if password else 'unused'
        async with async_session() as db:
            db.add_all([User(id=actor, username=actor, password_hash=password_hash) for actor in (owner, other)])
            await db.flush()
            db.add(PentestSession(id=sid, user_id=owner, target='192.0.2.1', scope=scope))
            await db.flush()
            for source, status in zip(sources, ['200 OK', '403 Forbidden', '403 Forbidden'], strict=True):
                response = base64.b64encode(f'HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n'.encode()).decode()
                pair = inspect_pair('http://192.0.2.1/fixture?item=one&item=two', request, response, scope, retained_only=True)
                db.add(ChatLog(id=source, session_id=sid, role='tool_output', msg_type='burp_evidence',
                    content=json.dumps(pair['summary']), data={'source': 'burp_community_selected_history',
                    'digest': pair['digest'], 'protected_original': evidence_cipher().encrypt(
                        json.dumps(pair['original']).encode()).decode()}))
            await db.commit()

        store = TeamStore()
        observed_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        first, second, alias = (EvidenceInput(source_kind='chat', source_id=source, request_id=uuid.uuid4(),
                                             observed_at=observed_at) for source in sources)
        started = perf_counter()
        baseline = await store.catalog(sid, owner, first)
        first_catalog_ms = (perf_counter() - started) * 1000
        cognition = MissionCognition()

        async def change(model, **fields):
            current = await cognition.view(sid, owner)
            return await cognition.mutate(sid, owner, model(request_id=uuid.uuid4(), expected_revision=current['revision'], **fields))

        await change(UpdateContext, type='context_updated', context=Context(
            description='Review the saved availability observations.', language='en'))
        await change(ReviseObjective, type='objective_revised', objective=Objective(
            id='retained-observations', title='Compare availability reports', criteria=[
                {'id': 'compare', 'statement': 'Explain any difference in the retained observations.',
                 'evidence_references': [baseline['entity_id']]},
            ]))
        prepared = await change(PrepareReviewPlan, type='review_plan_prepared')
        original_plan = prepared['data']['review_plan']
        original_task, = original_plan['tasks']
        accepted = await change(ReviewDecision, type='review_decided', review_id=original_task['id'], decision='approved')
        await change(Discussion, type='discussion_added', text='Review based on the first saved observation.')
        before_conflict = await cognition.view(sid, owner)
        original = store._record_candidate_conflict

        async def interrupt(*args):
            await original(*args)
            await args[0].flush()
            raise RuntimeError('Interrupted before commit')

        with patch.object(store, '_record_candidate_conflict', side_effect=interrupt):
            with self.assertRaisesRegex(RuntimeError, 'Interrupted before commit'):
                await store.catalog(sid, owner, second)
        rolled_back = await store.view(sid, owner)
        self.assertEqual(rolled_back['cursor'], baseline['sequence'])
        self.assertEqual(rolled_back['evidence_conflicts'], [])
        self.assertEqual(await cognition.view(sid, owner), before_conflict)

        mutate = store.mutate

        async def lose_response(*args, **kwargs):
            await mutate(*args, **kwargs)
            raise RuntimeError('Interrupted after commit')

        with patch.object(store, 'mutate', side_effect=lose_response):
            started = perf_counter()
            interrupted, competing = await asyncio.gather(
                store.catalog(sid, owner, second), TeamStore().catalog(sid, owner, alias),
                return_exceptions=True)
            competing_catalog_ms = (perf_counter() - started) * 1000
        self.assertIsInstance(interrupted, RuntimeError)
        self.assertEqual(str(interrupted), 'Interrupted after commit')
        self.assertFalse(competing['duplicate'])
        delivered = await asyncio.gather(*(TeamStore().catalog(sid, owner, entry)
                                           for entry in (second, second, alias)))
        self.assertTrue(all(event['duplicate'] for event in delivered))
        with patch('llm.pool_manager.pool_manager.query', AsyncMock()) as model:
            await TeamStore().recover()
            state = await TeamStore().view(sid, owner)
            model.assert_not_awaited()
        candidate, = state['evidence_conflicts']
        task, = state['tasks']
        self.assertEqual(candidate['review_task_id'], task['id'])
        self.assertEqual(candidate['status_codes'], [200, 403])
        self.assertEqual(task['state'], 'queued')
        reopened = await cognition.view(sid, owner)
        self.assertEqual(reopened['review_plan']['status'], 'superseded')
        self.assertEqual(reopened['review_plan']['id'], original_plan['id'])
        events = await cognition.events(sid, owner, after=before_conflict['event_cursor'])
        notification, = events['events']
        self.assertEqual(notification['type'], 'review_inputs_changed')
        self.assertEqual(notification['correlation_id'], candidate['id'])
        self.assertEqual(reopened['event_cursor'], notification['sequence'])
        with self.assertRaises(HTTPException) as stale_plan:
            await change(ReviewDecision, type='review_decided', review_id=original_task['id'], decision='rejected')
        self.assertEqual(stale_plan.exception.status_code, 409)
        revision = await change(PrepareReviewPlan, type='review_plan_prepared')
        current_plan = revision['data']['review_plan']
        comparison, = current_plan['tasks']
        self.assertEqual(comparison['kind'], 'compare_evidence_conflict')
        self.assertEqual(comparison['status'], 'awaiting_review')
        self.assertEqual(current_plan['evidence_conflicts']['items'][candidate['id']]['evidence_references'],
                         candidate['evidence_references'])
        self.assertEqual(current_plan['reflection']['conflict_changes'][0]['id'], candidate['id'])
        await change(ReviewDecision, type='review_decided', review_id=comparison['id'], decision='approved')
        self.assertEqual((await cognition.view(sid, owner))['review_plan']['tasks'][0]['completion_status'], 'blocked')
        saved_events = await cognition.events(sid, owner)
        self.assertIn(accepted['id'], [item['id'] for item in saved_events['events']])
        proc = await asyncio.create_subprocess_exec(sys.executable, '-m',
            'integration.test_evidence_reevaluation_postgres', 'candidate', sid, owner,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
        self.assertEqual(proc.returncode, 0, stderr.decode())
        restarted = json.loads(stdout.splitlines()[-1])
        self.assertEqual(restarted['candidates'], [candidate])
        self.assertEqual(restarted['states'], {task['id']: 'queued'})
        self.assertEqual(state['research_hypotheses'], [])
        self.assertEqual(state['verification_findings'], [])
        disposition = ConflictDisposition(request_id=uuid.uuid4(), expected_revision=1,
                                         disposition='needs_more_evidence', reason='Check capture context')
        with self.assertRaises(HTTPException) as denied:
            await store.dispose_conflict(sid, other, candidate['id'], disposition)
        self.assertEqual(denied.exception.status_code, 404)
        updated = await store.dispose_conflict(sid, owner, candidate['id'], disposition)
        self.assertEqual(updated['data']['revision'], 2)
        self.assertEqual((await cognition.view(sid, owner))['review_plan']['status'], 'superseded')
        with self.assertRaises(HTTPException) as stale:
            await store.dispose_conflict(sid, owner, candidate['id'], disposition.model_copy(
                update={'request_id': uuid.uuid4()}))
        self.assertEqual(stale.exception.status_code, 409)
        rereview = await change(PrepareReviewPlan, type='review_plan_prepared')
        self.assertEqual(rereview['data']['review_plan']['evidence_conflicts']['items'][candidate['id']]['revision'], 2)
        destination = os.environ.get('ARIA_EVIDENCE_SQL_RESULT')
        live_revision = 2
        if password and (assets := os.environ.get('ARIA_CONFLICT_BROWSER_ASSETS')):
            from integration.evidence_conflict_browser import exercise
            if not destination:
                raise RuntimeError('Set ARIA_EVIDENCE_SQL_RESULT to retain the browser artifacts')
            await exercise(sid, owner, other, password, candidate, task, Path(assets), Path(destination).parent)
            current = await store.view(sid, owner)
            live_revision = current['evidence_conflicts'][0]['revision']
        await store.dispose_conflict(sid, owner, candidate['id'], disposition.model_copy(update={
            'request_id': uuid.uuid4(), 'expected_revision': live_revision, 'disposition': 'explained',
        }))
        resolved = await change(PrepareReviewPlan, type='review_plan_prepared')
        self.assertEqual(resolved['data']['review_plan']['evidence_conflicts']['items'], {})
        self.assertEqual(resolved['data']['review_plan']['tasks'][0]['kind'], 'review_retained_evidence')
        self.assertEqual((await cognition.view(sid, owner))['objectives'][0]['status'], 'unconfirmed')
        if destination:
            path = Path(destination).with_name('automatic-conflict.json')
            path.write_text(json.dumps({'rollback_cursor': rolled_back['cursor'], 'deliveries': delivered,
                                       'restarted': restarted,
                                       'recovered': state, 'disposition': updated,
                                       'cognition': {'rollback_preserved_plan': True, 'notification': notification,
                                                     'old_decision_preserved': True, 'compared_open_conflict': True,
                                                     'explained_conflict_left_objective_unconfirmed': True},
                                       'sample_wall_ms': {'first_catalog': first_catalog_ms,
                                           'two_competing_catalogs': competing_catalog_ms}}, indent=2) + '\n')

    async def test_conflicts_commit_recover_and_review_without_dispatch(self):
        from fastapi import HTTPException
        from sqlalchemy import select, text
        from sqlalchemy.exc import IntegrityError

        from memory.database_models import ChatLog, DecisionLog, PentestSession, User, async_session, engine
        from memory.research import CreateHypothesis, Hypothesis, ResearchStore, ResearchTransition
        from memory.team_tasks import EvidenceInput, KnowledgeInput, TeamStore
        from orchestrator.team_coordinator import TeamCoordinator

        self.addAsyncCleanup(engine.dispose)
        owner, other, sid, other_sid = (str(uuid.uuid4()) for _ in range(4))
        sources = [str(uuid.uuid4()) for _ in range(4)]
        async with async_session() as db:
            db.add_all([User(id=actor, username=actor, password_hash='unused') for actor in (owner, other)])
            await db.flush()
            db.add_all([PentestSession(id=engagement, user_id=actor, target='fixture.invalid', scope={})
                        for engagement, actor in ((sid, owner), (other_sid, other))])
            await db.flush()
            db.add_all([ChatLog(id=source, session_id=sid, role='tool_output',
                                content=f'Synthetic observation {index}')
                        for index, source in enumerate(sources)])
            await db.commit()

        team, research = TeamStore(), ResearchStore()
        refs = [(await team.catalog(sid, owner, EvidenceInput(
            request_id=uuid.uuid4(), source_kind='chat', source_id=source)))['entity_id'] for source in sources]
        candidate = (await research.create(sid, owner, CreateHypothesis(
            request_id=uuid.uuid4(), hypothesis=Hypothesis(title='Fixture interpretation',
                claim='The saved observations may represent the same state', supporting_evidence=refs[:1],
                alternative_explanations=['Different capture conditions'], prerequisites=['Saved controls'],
                validation_strategy='Compare retained observations', positive_controls=['Matching recorded state'],
                negative_controls=['Independent contradictory capture'], confidence=.3,
                uncertainty=['Conditions differ']))))['data']
        original = await team.knowledge(sid, owner, KnowledgeInput(
            request_id=uuid.uuid4(), kind='observation', text='Original observation',
            evidence_references=refs[:1], uncertainty='Single fixture'))

        def conflict(ref):
            return KnowledgeInput(request_id=uuid.uuid4(), kind='observation', text='Conflicting observation',
                                  evidence_references=[ref], uncertainty='Fixture control needed',
                                  contradicts=[original['entity_id']])

        async def rows():
            async with async_session() as db:
                events = (await db.scalars(select(DecisionLog.metadata_).where(
                    DecisionLog.session_id == sid, DecisionLog.decision_type == 'team_event'))).all()
                return sorted(events, key=lambda event: event['sequence'])

        before = await rows()
        append = team._append_evidence_reevaluation

        def fail_after_append(db, session, actor, state, event):
            append(db, session, actor, state, event)
            db.add(DecisionLog(id=original['id'], session_id=session, user_id=actor, decision_type='team_event'))

        with patch.object(team, '_append_evidence_reevaluation', side_effect=fail_after_append):
            with self.assertRaises(IntegrityError):
                await team.knowledge(sid, owner, conflict(refs[3]))
        self.assertEqual(await rows(), before)

        first, second = conflict(refs[1]), conflict(refs[2])
        results = await asyncio.gather(*(TeamStore().knowledge(sid, owner, entry)
                                        for entry in (first, second, first)))
        self.assertEqual(sum(event['duplicate'] for event in results), 1)
        repeated = await team.knowledge(sid, owner, first.model_copy(update={'request_id': uuid.uuid4()}))
        committed = await rows()
        by_sequence = {event['sequence']: event for event in committed}
        self.assertEqual(len(by_sequence), len(committed))
        groups = [[by_sequence[event['sequence'] + offset] for offset in range(3)]
                  for event in results if not event['duplicate']]
        for group in groups:
            self.assertEqual([event['collection'] for event in group], ['knowledge', 'research_hypotheses', 'tasks'])
            marker = group[1]['data']['history'][-1]
            self.assertEqual(marker['knowledge_id'], group[0]['entity_id'])
            self.assertEqual(marker['review_task_id'], group[2]['entity_id'])
        self.assertEqual(repeated['sequence'], max(by_sequence))

        view = await team.view(sid, owner)
        task_ids = [task['id'] for task in view['tasks']]
        self.assertEqual(len(task_ids), 2)
        self.assertEqual(view['research_hypotheses'][0]['revision'], candidate['revision'] + 2)
        for engagement, actor, code in ((sid, other, 404), (other_sid, other, 422)):
            with self.assertRaises(HTTPException) as denied:
                await team.knowledge(engagement, actor, conflict(refs[1]))
            self.assertEqual(denied.exception.status_code, code)
        with self.assertRaises(HTTPException) as stale:
            await research.transition(sid, owner, candidate['id'], ResearchTransition(
                request_id=uuid.uuid4(), expected_revision=candidate['revision'], state='HYPOTHESIZED',
                reason='Stale fixture edit'))
        self.assertEqual(stale.exception.status_code, 409)

        async def restart(mode):
            proc = await asyncio.create_subprocess_exec(sys.executable, '-m',
                'integration.test_evidence_reevaluation_postgres', mode, sid, owner, *task_ids,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                raise
            self.assertEqual(proc.returncode, 0, stderr.decode())
            return json.loads(stdout.splitlines()[-1])

        pending = await restart('pending')
        self.assertEqual(pending['states'], dict.fromkeys(task_ids, 'queued'))
        self.assertEqual(pending['revision'], candidate['revision'] + 2)
        calls = []

        async def review(actor, prompt, system):
            current = await team.view(sid, owner)
            from llm.engagement_budget import task_context
            current_id = task_context.get()['id']
            task = next(task for task in current['tasks'] if task['id'] == current_id)
            prerequisites = {row['id']: row['state'] for row in current['tasks'] if row['id'] in task['dependencies']}
            self.assertTrue(all(status == 'analyzed' for status in prerequisites.values()))
            calls.append({'task_id': current_id, 'dependencies': prerequisites})
            evidence = [row['id'] for row in json.loads(prompt)['saved_observations']]
            return {'success': True, 'content': json.dumps({'correlations': [{
                'finding': 'Fixture evidence is inconclusive', 'evidence_references': evidence,
                'disposition': 'inconclusive'}]})}

        with (patch('llm.pool_manager.pool_manager.query', AsyncMock(side_effect=review)),
              patch('memory.worker_jobs.worker_jobs.execute', AsyncMock()) as worker):
            completed = await TeamCoordinator().run_internal(sid, owner, task_ids)
            worker.assert_not_awaited()
        self.assertEqual(list(completed['states'].values()).count('analyzed'), 4)
        self.assertEqual(len(calls), 4)
        self.assertEqual(sum(bool(call['dependencies']) for call in calls), 2)
        recovered = await restart('completed')
        self.assertEqual(recovered['states'], completed['states'])
        self.assertEqual(recovered['model_calls'], 0)
        async with async_session() as db:
            database = (await db.execute(text('SELECT current_database(), version()'))).one()
            migration = await db.scalar(text('SELECT version_num FROM alembic_version'))
            decision_types = (await db.scalars(select(DecisionLog.decision_type).where(
                DecisionLog.session_id.in_([sid, other_sid])))).all()
        self.assertEqual(set(decision_types), {'team_event'})
        final = await team.view(sid, owner)
        self.assertEqual(final['verification_findings'], [])
        self.assertEqual((await team.view(other_sid, other))['cursor'], 0)

        artifact = {'database': database[0], 'postgres_version': database[1], 'alembic_revision': migration,
                    'engagement': sid, 'rollback_event_ids_before_and_after': [event['id'] for event in before],
                    'duplicate_deliveries': 1, 'semantic_replay': repeated['id'],
                    'isolation_statuses': [404, 422], 'stale_revision_status': 409,
                    'pending_process': pending, 'recovered_process': recovered,
                    'mock_model_calls': calls, 'worker_calls': worker.await_count,
                    'decision_types': sorted(set(decision_types)), 'verified_findings': 0,
                    'ledger': await rows()}
        if destination := os.environ.get('ARIA_EVIDENCE_SQL_RESULT'):
            Path(destination).write_text(json.dumps(artifact, indent=2) + '\n')


async def readback(mode, sid, owner, task_ids):
    from memory.database_models import engine
    from memory.team_tasks import TeamStore
    from orchestrator.team_coordinator import TeamCoordinator

    try:
        team = TeamStore()
        await team.recover()
        view = await team.view(sid, owner)
        states = {task['id']: task['state'] for task in view['tasks']}
        if mode == 'candidate':
            print(json.dumps({'pid': os.getpid(), 'states': states, 'candidates': view['evidence_conflicts']}))
            return
        model = AsyncMock(side_effect=AssertionError('Recovery must not call the model'))
        if mode == 'completed':
            with patch('llm.pool_manager.pool_manager.query', model):
                states = (await TeamCoordinator().run_internal(sid, owner, task_ids))['states']
        print(json.dumps({'pid': os.getpid(), 'states': states, 'model_calls': model.await_count,
                          'revision': view['research_hypotheses'][0]['revision']}))
    finally:
        await engine.dispose()


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] in {'pending', 'completed', 'candidate'}:
        asyncio.run(readback(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]))
    else:
        unittest.main()
