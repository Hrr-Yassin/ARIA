"""Verify the retained objective check with disposable Redis and a real Celery worker."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from base64 import b64decode, b64encode
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from uuid import uuid4
from unittest.mock import patch

import httpx
import psutil
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select, text, update

from integration.mission_disposable import HAR_FIXTURE, command

REDIS_IMAGE = 'docker.io/library/redis:7.4.1'


async def wait_for_redis(redis: Redis) -> None:
    async with asyncio.timeout(15):
        while True:
            try:
                if await redis.ping():
                    return
            except RedisError:
                await asyncio.sleep(0.15)


@asynccontextmanager
async def review_worker(database_url: str, redis_url: str, log_path: Path):
    with log_path.open('wb') as stream:
        process = await asyncio.create_subprocess_exec(
            sys.executable, '-m', 'celery', '-A', 'orchestrator.mission_review_queue:app', 'worker',
            '--queues', 'aria.mission.review', '--concurrency=1', '--loglevel=INFO',
            '--without-gossip', '--without-mingle', '--without-heartbeat',
            stdout=stream, stderr=stream, env={
                **os.environ, 'DATABASE_URL': database_url, 'REDIS_URL': redis_url,
                'MISSION_REVIEW_QUEUE_ENABLED': 'true', 'KALI_AGENT_URL': '', 'FERNET_PREVIOUS_KEYS': '[]',
            },
        )
        try:
            async with asyncio.timeout(15):
                while ' ready.' not in log_path.read_text(errors='replace'):
                    if process.returncode is not None:
                        raise RuntimeError('The fixture Celery worker exited during startup')
                    await asyncio.sleep(0.1)
            yield process, log_path
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), 5)
                except TimeoutError:
                    process.kill()
                    await process.wait()


async def exercise_delivery(client: httpx.AsyncClient, owner: dict, foreign: dict, mission: str,
                            revision: int, redis: Redis, container: str, database_url: str,
                            redis_url: str, output: Path) -> dict:
    from alembic import command as alembic
    from alembic.config import Config
    from sqlalchemy.exc import DBAPIError

    from memory.database_models import MissionReviewJob, async_session
    from orchestrator.mission_review_queue import MAX_DELIVERIES, QUEUE, TASK, app, relay_once

    async def dispatch_due(job_id: str, *, attempts: int | None = None) -> None:
        # Advance the fixture lease so the suite needn't wait for the production interval.
        values = {'available_at': func.now()}
        if attempts is not None:
            values['delivery_attempts'] = attempts
        async with async_session() as db:
            result = await db.execute(update(MissionReviewJob).where(MissionReviewJob.id == job_id).values(**values))
            assert result.rowcount == 1
            await db.commit()

    async def read(path: str) -> dict:
        response = await client.get(path, headers=owner)
        response.raise_for_status()
        return response.json()

    async def change(path: str, kind: str, **data) -> dict:
        response = await client.post(path, headers=owner, json={
            'type': kind, 'request_id': str(uuid4()), 'expected_revision': (await read(path))['revision'], **data,
        })
        response.raise_for_status()
        return response.json()

    body = {'type': 'objective_check_requested', 'request_id': str(uuid4()), 'expected_revision': revision,
            'objective_id': 'artifact-integrity'}
    assert (await client.post(mission, headers=foreign, json=body)).status_code in {403, 404}
    queued = await client.post(mission, headers=owner, json=body)
    queued.raise_for_status()
    check = queued.json()['data']['check']
    job_id = check['id']
    repeat = await client.post(mission, headers=owner, json=body)
    assert repeat.json()['duplicate'] and repeat.json()['data']['check'] == check
    assert (await client.post(mission, headers=owner, json={**body, 'request_id': str(uuid4()),
        'expected_revision': queued.json()['revision']})).status_code == 409
    assert (await read(mission))['objective_checks']['artifact-integrity']['status'] == 'queued'
    try:
        await asyncio.to_thread(alembic.downgrade, Config('alembic.ini'), '0006')
    except DBAPIError as error:
        assert 'Drain pending mission review checks before downgrading' in str(error)
    else:
        raise AssertionError('Downgrade discarded a pending objective check')
    async with async_session() as db:
        assert await db.scalar(text('SELECT version_num FROM alembic_version')) == '0008'
        pending = await db.get(MissionReviewJob, job_id)
        assert pending is not None and pending.kind == 'objective_check'

    await wait_for_redis(redis)
    key = 'aria:mission:' + QUEUE
    assert sum(await asyncio.gather(relay_once(), relay_once())) == 1
    payload, = await redis.lrange(key, 0, -1)
    args, kwargs, _ = json.loads(b64decode(json.loads(payload)['body']))
    assert args == [job_id] and kwargs == {}
    await asyncio.to_thread(command, 'stop', '-t', '2', container)
    await dispatch_due(job_id)
    assert await relay_once() == 1
    assert (await read(mission))['objective_checks']['artifact-integrity']['status'] == 'queued'
    await asyncio.to_thread(command, 'start', container)
    await wait_for_redis(redis)
    assert await redis.llen(key) == 0
    await dispatch_due(job_id)

    async with review_worker(database_url, redis_url, output / 'celery-recovery-worker.log') as (worker, log_path):
        async def finished(path: str, objective: str) -> dict:
            async with asyncio.timeout(15):
                while (state := await read(path))['objective_checks'][objective]['status'] == 'queued':
                    await asyncio.sleep(0.15)
            return state

        start = perf_counter()
        assert await relay_once() == 1
        state = await finished(mission, 'artifact-integrity')
        elapsed_ms = round((perf_counter() - start) * 1000, 2)
        assert state['objective_checks']['artifact-integrity']['status'] == 'completed'
        assert next(item for item in state['objectives'] if item['id'] == 'artifact-integrity')['status'] == 'verified'
        assert state['objective_checks']['artifact-integrity']['delivery_attempts'] == 3
        repeat_task = await asyncio.to_thread(app.send_task, TASK, args=(job_id,))
        async with asyncio.timeout(15):
            while f'{repeat_task.id}] succeeded' not in log_path.read_text(errors='replace'):
                await asyncio.sleep(0.1)
        history = (await read(mission + '/events?limit=100'))['events']
        settled = [item for item in history if item['type'] == 'objective_check_settled'
                   and item['correlation_id'] == body['request_id']]
        assert len(settled) == 1 and settled[0]['origin'] == 'local_review_queue'
        interrupted = await change(mission, 'objective_check_requested', objective_id='artifact-integrity')
        interrupted_id = interrupted['data']['check']['id']
        child, = psutil.Process(worker.pid).children()
        async with async_session() as block_reads:
            await block_reads.execute(text('LOCK TABLE chat_logs IN ACCESS EXCLUSIVE MODE'))
            assert await relay_once() == 1
            async with asyncio.timeout(10):
                while True:
                    async with async_session() as observe:
                        waiting_on_artifact = await observe.scalar(text("""
                            SELECT EXISTS (SELECT FROM pg_stat_activity
                              WHERE datname = current_database() AND wait_event_type = 'Lock'
                                AND query LIKE 'SELECT chat_logs.%')
                        """))
                    if waiting_on_artifact:
                        break
                    await asyncio.sleep(0.1)
            child.kill()
            await asyncio.to_thread(child.wait, 5)
            await block_reads.rollback()
        uncommitted = await read(mission)
        assert uncommitted['revision'] == interrupted['revision']
        assert uncommitted['objective_checks']['artifact-integrity']['status'] == 'queued'
        await dispatch_due(interrupted_id)
        assert await relay_once() == 1
        healed = await finished(mission, 'artifact-integrity')
        assert healed['objective_checks']['artifact-integrity']['status'] == 'completed'
        assert healed['objective_checks']['artifact-integrity']['delivery_attempts'] == 2
        history = (await read(mission + '/events?limit=100'))['events']
        assert sum(item['type'] == 'objective_check_settled' and item['correlation_id'] == interrupted['correlation_id']
                   for item in history) == 1

        created = (await client.post('/api/mission/cognition/conversations', headers=owner, json={
            'request_id': str(uuid4()), 'message': 'Verify the integrity of the retained HTTP archive.',
        })).raise_for_status().json()
        prefix = f"/api/mission/{created['session_id']}"
        conversation = prefix + '/cognition'
        await change(conversation, 'conversation_review_started')
        imported = (await client.post(prefix + '/traffic/import-har', headers={
            **owner, 'Content-Type': 'application/har+json',
        }, content=HAR_FIXTURE.read_bytes())).raise_for_status().json()
        check_request = await change(conversation, 'archive_integrity_requested', capture_id=imported['capture_ids'][0])
        queued_archive = check_request['data']['check']
        assert queued_archive['objective_id'] == 'conversation-objective'
        initial = await read(conversation)
        assert initial['objectives'][0]['status'] == 'unconfirmed'
        assert initial['objective_checks']['conversation-objective']['status'] == 'queued'
        archive_start = perf_counter()
        assert await relay_once() == 1
        checked_archive = await finished(conversation, 'conversation-objective')
        archive_ms = round((perf_counter() - archive_start) * 1000, 2)
        assert checked_archive['objective_checks']['conversation-objective']['status'] == 'completed'
        assert checked_archive['objectives'][0]['status'] == 'verified'
        assert checked_archive['review_plan']['tasks'][0]['status'] == 'awaiting_review'
        assert checked_archive['review_plan']['tasks'][0]['evidence_references'] == [check_request['data']['evidence']['id']]
        events = (await read(conversation + '/events'))['events']
        assert any(item['type'] == 'objective_check_settled' and item['origin'] == 'local_review_queue'
                   and item['correlation_id'] == check_request['correlation_id'] for item in events)
        processes = [psutil.Process(worker.pid), *psutil.Process(worker.pid).children(recursive=True)]
        worker_rss_bytes = sum(process.memory_info().rss for process in processes)
        worker_cpu_seconds = sum(process.cpu_times().user + process.cpu_times().system for process in processes)

    created = await client.post('/api/mission/cognition/sessions', headers=owner, json={'name': 'Queue fixture'})
    created.raise_for_status()
    scratch = f"/api/mission/{created.json()['session_id']}/cognition"
    goal = {'id': 'retain', 'title': 'Retain audit material', 'criteria': [{'id': 'read', 'statement': 'Read the record'}]}
    await change(scratch, 'objective_revised', objective=goal)
    first = (await change(scratch, 'objective_check_requested', objective_id='retain'))['data']['check']
    await change(scratch, 'objective_revised', objective={**goal, 'title': 'Revise audit objectives'})
    assert (await read(scratch))['objective_checks']['retain']['status'] == 'superseded'
    second = (await change(scratch, 'objective_check_requested', objective_id='retain'))['data']['check']
    await dispatch_due(second['id'], attempts=MAX_DELIVERIES)
    assert await relay_once() == 1
    assert (await read(scratch))['objective_checks']['retain']['code'] == 'delivery_exhausted'
    third = (await change(scratch, 'objective_check_requested', objective_id='retain'))['data']['check']
    await change(scratch, 'mission_cancelled')
    assert (await read(scratch))['objective_checks']['retain']['status'] == 'cancelled'
    async with async_session() as db:
        for identity in (job_id, interrupted_id, queued_archive['id'], first['id'], second['id'], third['id']):
            assert await db.get(MissionReviewJob, identity) is None
    return {
        'redis_restart_lost_transport_only': True,
        'terminated_worker_rolled_back_and_recovered': True,
        'duplicate_broker_message_no_second_settlement': True,
        'only_job_identity_sent_to_redis': True,
        'foreign_request_denied': True,
        'stale_and_cancelled_jobs_removed': True,
        'delivery_limit_records_failure': True,
        'downgrade_refused_to_discard_pending_objective_check': True,
        'delivery_lease_advanced_in_fixture': True,
        'recovered_delivery_to_verified_ms': elapsed_ms,
        'conversation_archive_delivery_to_verified_ms': archive_ms,
        'worker_process_rss_bytes': worker_rss_bytes,
        'worker_process_cpu_seconds': round(worker_cpu_seconds, 3),
    }


async def exercise_plan_rebuild(client: httpx.AsyncClient, owner: dict, database_url: str,
                                redis_url: str, output: Path) -> tuple[str, dict]:
    from alembic import command as alembic
    from alembic.config import Config
    from sqlalchemy.exc import DBAPIError

    from memory.burp_community import inspect_pair
    from memory.database_models import ChatLog, MissionReviewJob, PentestSession, async_session
    from memory.team_tasks import team_store
    from orchestrator.mission_review_queue import TASK, app, relay_once
    from security.encryption import evidence_cipher

    created = await client.post('/api/mission/cognition/sessions', headers=owner,
                                json={'name': 'Conflicting archive observations'})
    created.raise_for_status()
    sid = created.json()['session_id']
    scope = {'targets': ['192.0.2.1'], 'ports': [80]}
    # The fixture imports synthetic response records. It never opens a target connection.
    request = b64encode(b'GET /archive HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n').decode()
    sources = [str(uuid4()), str(uuid4())]
    async with async_session() as db:
        mission = await db.get(PentestSession, sid)
        mission.scope = {**mission.scope, **scope}
        for source, status in zip(sources, ['200 OK', '403 Forbidden'], strict=True):
            response = b64encode(f'HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n'.encode()).decode()
            pair = inspect_pair('http://192.0.2.1/archive', request, response, scope, retained_only=True)
            db.add(ChatLog(id=source, session_id=sid, role='tool_output', msg_type='burp_evidence',
                           content=json.dumps(pair['summary']), data={
                               'source': 'burp_community_selected_history', 'digest': pair['digest'],
                               'protected_original': evidence_cipher().encrypt(json.dumps(pair['original']).encode()).decode(),
                           }))
        await db.commit()

    path = f'/api/mission/{sid}/cognition'
    team = f'/api/team/{sid}'

    async def read(url: str = path) -> dict:
        response = await client.get(url, headers=owner)
        response.raise_for_status()
        return response.json()

    async def mutate(kind: str, **values) -> httpx.Response:
        return await client.post(path, headers=owner, json={
            'type': kind, 'request_id': str(uuid4()), 'expected_revision': (await read())['revision'], **values,
        })

    async def jobs() -> list[MissionReviewJob]:
        async with async_session() as db:
            return (await db.scalars(select(MissionReviewJob).where(MissionReviewJob.session_id == sid))).all()

    recorded = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    first, second = [{'request_id': str(uuid4()), 'source_kind': 'chat', 'source_id': source, 'observed_at': recorded}
                     for source in sources]
    initial_evidence = (await client.post(team + '/evidence', headers=owner, json=first)).raise_for_status().json()
    (await mutate('context_updated', context={'language': 'en',
        'description': 'Compare the saved archive availability observations.'})).raise_for_status()
    (await mutate('objective_revised', objective={'id': 'archive', 'title': 'Compare archive observations',
        'criteria': [{'id': 'compare', 'statement': 'Explain any difference in the retained observations.',
                      'evidence_references': [initial_evidence['entity_id']]}]})).raise_for_status()
    original = (await mutate('review_plan_prepared')).raise_for_status().json()['data']['review_plan']
    task, = original['tasks']
    approved = (await mutate('review_decided', review_id=task['id'], decision='approved')).raise_for_status().json()
    before = await read()
    append_conflict = team_store._record_candidate_conflict

    async def interrupt(db, *args):
        await append_conflict(db, *args)
        await db.flush()
        raise RuntimeError('fixture interruption before the conflict commit')

    with patch.object(team_store, '_record_candidate_conflict', side_effect=interrupt):
        try:
            await client.post(team + '/evidence', headers=owner, json=second)
        except RuntimeError as error:
            assert str(error) == 'fixture interruption before the conflict commit'
        else:
            raise AssertionError('The fixture did not interrupt the conflict transaction')
    assert await read() == before and not await jobs()
    assert (await read(team))['evidence_conflicts'] == []

    responses = await asyncio.gather(*(client.post(team + '/evidence', headers=owner, json=second) for _ in range(2)))
    assert sorted(response.raise_for_status().json()['duplicate'] for response in responses) == [False, True]
    conflict, = (await read(team))['evidence_conflicts']
    staged = await read()
    pending, = await jobs()
    assert pending.kind == 'plan_rebuild' and staged['review_rebuild']['id'] == pending.id
    assert staged['review_plan']['status'] == 'superseded' and staged['review_rebuild']['status'] == 'queued'
    stale = await mutate('review_decided', review_id=task['id'], decision='rejected')
    assert stale.status_code == 409, stale.text
    try:
        await asyncio.to_thread(alembic.downgrade, Config('alembic.ini'), '0007')
    except DBAPIError as error:
        assert 'Drain pending review plan revisions before downgrading' in str(error)
    else:
        raise AssertionError('Downgrade lost a pending review plan revision')
    disposition = team + f"/evidence-conflicts/{conflict['id']}/disposition"

    async def dispose(revision: int, status: str) -> None:
        response = await client.post(disposition, headers=owner, json={
            'expected_revision': revision, 'request_id': str(uuid4()), 'disposition': status,
            'reason': 'Compare only the retained records.',
        })
        response.raise_for_status()

    await dispose(1, 'needs_more_evidence')
    coalesced, = await jobs()
    assert coalesced.id == pending.id
    async with review_worker(database_url, redis_url, output / 'celery-plan-worker.log') as (_, worker_log):
        start = perf_counter()
        assert await relay_once() == 1
        async with asyncio.timeout(15):
            while (current := await read())['review_rebuild']['status'] == 'queued':
                await asyncio.sleep(0.15)
        delivery_ms = round((perf_counter() - start) * 1000, 2)
        assert current['review_rebuild']['status'] == 'completed'
        plan = current['review_plan']
        assert plan['id'] == current['review_rebuild']['new_plan_id'] != original['id']
        comparison, = plan['tasks']
        assert comparison['id'] != task['id'] and comparison['status'] == 'awaiting_review'
        assert comparison['kind'] == 'compare_evidence_conflict'
        assert plan['evidence_conflicts']['items'][conflict['id']]['revision'] == 2
        assert plan['reflection']['previous_plan_id'] == original['id']
        replayed = await asyncio.to_thread(app.send_task, TASK, args=(pending.id,))
        async with asyncio.timeout(15):
            while f'{replayed.id}] succeeded' not in worker_log.read_text(errors='replace'):
                await asyncio.sleep(0.1)
        events = (await read(path + '/events'))['events']
        settled, = [event for event in events if event['type'] == 'review_plan_rebuild_settled']
        assert settled['correlation_id'] == conflict['id']
        assert any(event['id'] == approved['id'] for event in events)
        assert await read() == current and not await jobs()

    return sid, {
        'conflict_rollback_preserved_plan_and_empty_outbox': True,
        'conflict_and_rebuild_committed_together': True,
        'replayed_catalog_and_worker_delivery_produced_one_rebuild': True,
        'coalesced_to_latest_conflict_revision': True,
        'stale_decision_denied_and_prior_decision_preserved': True,
        'replacement_requires_fresh_review': True,
        'downgrade_refused_to_discard_pending_revision': True,
        'delivery_to_rebuilt_plan_ms': delivery_ms,
    }


async def exercise_manual_plan_fallback(client: httpx.AsyncClient, owner: dict, sid: str) -> None:
    from memory.database_models import MissionReviewJob, async_session

    team = f'/api/team/{sid}'
    path = f'/api/mission/{sid}/cognition'
    conflict, = (await client.get(team, headers=owner)).raise_for_status().json()['evidence_conflicts']
    disposition = team + f"/evidence-conflicts/{conflict['id']}/disposition"
    updated = await client.post(disposition, headers=owner, json={
        'expected_revision': conflict['revision'], 'request_id': str(uuid4()), 'disposition': 'explained',
        'reason': 'The saved observations describe two different archival states.',
    })
    updated.raise_for_status()
    queued = (await client.get(path, headers=owner)).raise_for_status().json()
    assert queued['review_rebuild']['status'] == 'queued'
    prepared = (await client.post(path, headers=owner, json={'type': 'review_plan_prepared',
        'request_id': str(uuid4()), 'expected_revision': queued['revision']})).raise_for_status().json()['data']
    assert prepared['stopped_rebuild']['code'] == 'plan_prepared_by_operator'
    assert prepared['review_plan']['evidence_conflicts']['items'] == {}
    assert prepared['review_plan']['tasks'][0]['status'] == 'awaiting_review'
    async with async_session() as db:
        assert await db.get(MissionReviewJob, queued['review_rebuild']['id']) is None


async def exercise_integrity_rebuild(client: httpx.AsyncClient, owner: dict, mission: str, revision: int,
                                     prior_plan: dict, evidence_id: str, database_url: str, redis_url: str,
                                     output: Path, *, queued: bool) -> tuple[dict, float]:
    from orchestrator.mission_review_queue import relay_once

    async def read(suffix: str = '') -> dict:
        return (await client.get(mission + suffix, headers=owner)).raise_for_status().json()

    request_id = str(uuid4())
    check_request = {'type': 'objective_check_requested' if queued else 'objective_checked',
                     'request_id': request_id, 'expected_revision': revision, 'objective_id': 'artifact-integrity'}
    previous, current = ('verified', 'contradicted') if queued else ('contradicted', 'verified')
    expected = [{'evidence_reference': evidence_id, 'previous_status': previous, 'current_status': current}]
    async with review_worker(database_url, redis_url, output / f'celery-integrity-{current}.log'):
        submitted = (await client.post(mission, headers=owner, json=check_request)).raise_for_status().json()
        if queued:
            assert (await read())['revision'] == submitted['revision']
            assert await relay_once() == 1
            async with asyncio.timeout(15):
                while (await read())['objective_checks']['artifact-integrity']['status'] == 'queued':
                    await asyncio.sleep(0.15)
            candidates = (await read(f"/events?after={submitted['sequence']}"))['events']
            verified, = candidates
            assert verified['type'] == 'objective_check_settled'
        else:
            verified = submitted

        data = verified['data']
        assert data['invalidated_plan'] == {'id': prior_plan['id'], 'cause': 'evidence_integrity', 'source_changes': expected}
        assert data['objective']['status'] == current
        staged = await read()
        assert staged['review_plan']['status'] == 'superseded'
        assert data['rebuild'] == staged['review_rebuild']
        assert staged['review_rebuild']['cause'] == 'evidence_integrity'
        replay = (await client.post(mission, headers=owner, json=check_request)).raise_for_status().json()
        assert replay['id'] == submitted['id'] and replay['duplicate']

        started = perf_counter()
        assert await relay_once() == 1
        async with asyncio.timeout(15):
            while (rebuilt := await read())['review_rebuild']['status'] == 'queued':
                await asyncio.sleep(0.15)
        latency_ms = round((perf_counter() - started) * 1000, 2)
        assert rebuilt['review_rebuild']['status'] == 'completed'
        plan = rebuilt['review_plan']
        assert plan['id'] != prior_plan['id'] and plan['status'] == 'current'
        assert plan['reflection']['previous_plan_id'] == prior_plan['id']
        assert plan['reflection']['source_changes'] == expected
        assert all(task['status'] == 'awaiting_review' for task in plan['tasks'])
        events = (await read(f"/events?after={verified['sequence']}"))['events']
        settlement, = events
        assert settlement['type'] == 'review_plan_rebuild_settled' and settlement['correlation_id'] == request_id
        assert await relay_once() == 0
    return plan, latency_ms


async def exercise_research_events(client: httpx.AsyncClient, owner: dict, sid: str, *,
                                   inspect_event: Callable[[str], Awaitable[None]] | None = None) -> dict:
    from memory.database_models import MissionReviewJob, async_session
    from memory.mission_cognition import mission_cognition
    from orchestrator.mission_review_queue import relay_once

    mission = f'/api/mission/{sid}/cognition'
    team = f'/api/team/{sid}'
    research = team + '/research/hypotheses'

    async def read(path: str = mission) -> dict:
        return (await client.get(path, headers=owner)).raise_for_status().json()

    async def post(path: str, **body) -> dict:
        return (await client.post(path, headers=owner, json={
            'request_id': str(uuid4()), **body,
        })).raise_for_status().json()

    async def settle(source: dict, prior: dict, expected: dict[str, int]) -> tuple[dict, dict]:
        if inspect_event is None:
            assert await relay_once() == 1
        async with asyncio.timeout(15):
            while True:
                events = (await read(f"{mission}/events?after={prior['event_cursor']}"))['events']
                correlated = [record for record in events if record['correlation_id'] == source['id']]
                if len(correlated) >= 2:
                    change, result = correlated
                    break
                await asyncio.sleep(0.15)
        assert change['type'] == 'review_reasoning_changed' and change['origin'] == 'research_ledger'
        assert result['type'] == 'review_plan_rebuild_settled' and result['data']['rebuild']['status'] == 'completed'
        assert change['data']['source_collection'] == source['collection']
        assert change['data']['plan_id'] == prior['review_plan']['id']
        plan = result['data']['review_plan']
        assert plan['id'] != prior['review_plan']['id']
        assert all(task['status'] == 'awaiting_review' for task in plan['tasks'])
        actual = {key: item['revision'] for key, item in plan['reasoning_context']['items'].items()}
        assert actual == expected, actual
        return await read(), change

    initial = await read()
    task, = initial['review_plan']['tasks']
    linked, = task['evidence_references']
    other = next(record['id'] for record in (await read(team))['evidence'] if record['id'] != linked)
    approved = await post(mission, type='review_decided', review_id=task['id'],
                          expected_revision=initial['revision'], decision='approved')
    before = await read()
    hypothesis = {
        'title': 'The archive observations may describe different retained copies',
        'claim': 'The archive reports may represent different saved copies.',
        'supporting_evidence': [linked], 'alternative_explanations': ['The same copy was used in both records.'],
        'prerequisites': ['Read the saved archive annotations.'], 'validation_strategy': 'Compare only the saved observations.',
        'positive_controls': ['A shared archive identifier.'], 'negative_controls': ['Independent saved copies.'],
        'confidence': 0.4, 'uncertainty': ['The source copy is unknown.'],
    }
    await post(research, hypothesis={**hypothesis, 'supporting_evidence': [other]})
    assert await read() == before

    original = mission_cognition.note_research_changed_locked
    body = {'request_id': str(uuid4()), 'hypothesis': hypothesis}

    async def interrupt(db, *args):
        await original(db, *args)
        await db.flush()
        raise RuntimeError('fixture interruption before research commit')

    with patch.object(mission_cognition, 'note_research_changed_locked', side_effect=interrupt):
        try:
            await client.post(research, headers=owner, json=body)
        except RuntimeError as error:
            assert str(error) == 'fixture interruption before research commit'
        else:
            raise AssertionError('The fixture did not interrupt the transaction')
    async with async_session() as db:
        assert await db.scalar(select(MissionReviewJob.id).where(MissionReviewJob.session_id == sid)) is None
    assert await read() == before
    preserved, = (await read(team + '/research'))['hypotheses']
    assert preserved['supporting_evidence'] == [other]

    responses = await asyncio.gather(*(client.post(research, headers=owner, json=body) for _ in range(2)))
    receipts = [response.raise_for_status().json() for response in responses]
    assert sorted(result['duplicate'] for result in receipts) == [False, True]
    origin = receipts[0]
    hypothesis_ref = 'hypothesis:' + origin['entity_id']
    current, change = await settle(origin, before, {hypothesis_ref: 1})
    if inspect_event is not None:
        await inspect_event(change['id'])
    stale = await client.post(mission, headers=owner, json={
        'type': 'review_decided', 'request_id': str(uuid4()), 'expected_revision': current['revision'],
        'review_id': task['id'], 'decision': 'rejected',
    })
    assert stale.status_code == 409, stale.text
    events = (await read(mission + '/events'))['events']
    assert any(record['id'] == approved['id'] for record in events)

    observation = await post(team + '/knowledge', kind='observation', text='The saved archive report describes a single copy.',
                             evidence_references=[linked], uncertainty='The archive identifier is missing.')
    challenge = await post(team + '/knowledge', kind='observation', text='A second saved report describes a different copy.',
                           evidence_references=[other], uncertainty='The relationship between the copies is unknown.',
                           contradicts=[observation['entity_id']])
    current, _ = await settle(challenge, current, {hypothesis_ref: 2})
    updated_model = (await client.put(team + '/research/application-model', headers=owner, json={
        'request_id': str(uuid4()), 'expected_revision': 0, 'nodes': [], 'edges': [],
        'uncertainty': ['The characteristics of the saved copies changed.'],
    })).raise_for_status().json()
    current, _ = await settle(updated_model, current, {})
    reopened = await post(research + f"/{origin['entity_id']}/transition", expected_revision=2,
                          state='HYPOTHESIZED', reason='Review the saved evidence using the new model revision.')
    await settle(reopened, current, {hypothesis_ref: 3})
    return {'atomic_research_event_and_rebuild': True, 'unrelated_research_preserved_plan': True,
            'duplicate_request_produced_one_rebuild': True, 'stale_decision_denied': True,
            'retained_knowledge_conflict_revised_research': True, 'model_revision_retired_stale_link': True,
            'revalidated_hypothesis_reentered_plan': True}
