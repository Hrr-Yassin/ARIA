"""Exercise defensive Mission Workspace against a new, loopback-only PostgreSQL database."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from statistics import median
from subprocess import check_output
from time import perf_counter
from uuid import uuid4
from unittest.mock import AsyncMock, patch

import httpx

from integration.mission_disposable import HAR_FIXTURE, IMAGE, ROLE, command

DATABASE = 'aria_vnext_fixture'
RESTORED_DATABASE = 'aria_vnext_restored'
USERNAME = 'vnext-fixture'


async def database_ready(url: str) -> None:
    import asyncpg
    from sqlalchemy.engine import make_url

    dsn = make_url(url).set(drivername='postgresql').render_as_string(hide_password=False)
    for _ in range(60):
        try:
            connection = await asyncpg.connect(dsn, timeout=1)
        except (OSError, TimeoutError, asyncpg.PostgresError):
            await asyncio.sleep(0.25)
        else:
            await connection.close()
            return
    raise RuntimeError('Disposable PostgreSQL did not start')


async def exercise_competing_revision_retry(client: httpx.AsyncClient, owner: dict) -> None:
    created = await client.post('/api/mission/cognition/sessions', headers=owner,
                                json={'name': 'R19 competing revision recovery'})
    created.raise_for_status()
    path = f"/api/mission/{created.json()['session_id']}/cognition"

    async def snapshot() -> dict:
        response = await client.get(path, headers=owner)
        response.raise_for_status()
        return response.json()

    initial = await snapshot()
    assert initial['review_only'] is True

    async def ledger() -> list[dict]:
        response = await client.get(path + '/events', headers=owner, params={'after': initial['event_cursor']})
        response.raise_for_status()
        page = response.json()
        assert page['has_more'] is False
        return page['events']

    notes = [
        {'type': 'discussion_added', 'text': text, 'request_id': str(uuid4()),
         'expected_revision': initial['revision']}
        for text in ('Synthetic archive index reviewed.', 'Synthetic restoration checklist reviewed.')
    ]
    responses = await asyncio.gather(*(client.post(path, headers=owner, json=note) for note in notes))
    assert sorted(response.status_code for response in responses) == [200, 409], [r.text for r in responses]
    winner_index = next(index for index, response in enumerate(responses) if response.status_code == 200)
    winner, loser = notes[winner_index], notes[1 - winner_index]
    winner_event, = await ledger()
    assert winner_event['type'] == 'discussion_added'
    assert winner_event['correlation_id'] == winner['request_id'] and winner_event['data']['text'] == winner['text']
    assert winner_event['revision'] == initial['revision'] + 1

    refreshed = await snapshot()
    assert [item['text'] for item in refreshed['discussion']] == [winner['text']]
    assert refreshed['revision'] == winner_event['revision']
    retry = await client.post(path, headers=owner, json={**loser, 'expected_revision': refreshed['revision']})
    assert retry.status_code == 200, retry.text
    receipt = retry.json()
    assert receipt['duplicate'] is False
    assert receipt['revision'] == refreshed['revision'] + 1

    first, second = await ledger()
    assert first == winner_event
    assert {**second, 'duplicate': False} == receipt
    assert second['type'] == 'discussion_added'
    assert second['correlation_id'] == loser['request_id'] and second['data']['text'] == loser['text']
    final = await snapshot()
    assert final['revision'] == second['revision']
    assert [item['text'] for item in final['discussion']] == [winner['text'], loser['text']]


async def exercise_completion(client: httpx.AsyncClient, owner: dict,
                              complete_in_browser: Callable[[str], Awaitable[None]] | None = None,
                              reopen_in_browser: Callable[[str], Awaitable[None]] | None = None) -> dict:
    from memory.database_models import ChatLog, async_session

    created = await client.post('/api/mission/cognition/sessions', headers=owner,
                                json={'name': 'Retained archive closure'})
    created.raise_for_status()
    sid = created.json()['session_id']
    path = f'/api/mission/{sid}/cognition'

    async def snapshot() -> dict:
        result = await client.get(path, headers=owner)
        result.raise_for_status()
        return result.json()

    async def mutate(kind, **payload):
        return await client.post(path, headers=owner, json={
            'type': kind, 'request_id': str(uuid4()), 'expected_revision': (await snapshot())['revision'], **payload,
        })

    assert (await mutate('mission_completed')).status_code == 409
    imported = await client.post(f'/api/mission/{sid}/traffic/import-har',
                                 headers={**owner, 'Content-Type': 'application/har+json'},
                                 content=HAR_FIXTURE.read_bytes())
    imported.raise_for_status()
    capture = imported.json()['capture_ids'][0]
    catalogued = await client.post(f'/api/team/{sid}/evidence', headers=owner,
                                  json={'request_id': str(uuid4()), 'source_kind': 'chat', 'source_id': capture})
    catalogued.raise_for_status()
    evidence_id = catalogued.json()['entity_id']
    (await mutate('context_updated', context={'description': 'Check the integrity of an archived review capture.',
                                              'language': 'en'})).raise_for_status()
    (await mutate('objective_revised', objective={'id': 'archive', 'title': 'Verify retained capture integrity',
        'criteria': [{'id': 'seal', 'statement': 'The archive binding and digest verify',
                      'check': 'retained_har_integrity', 'evidence_references': [evidence_id]}],
    })).raise_for_status()
    checked = await mutate('objective_checked', objective_id='archive')
    checked.raise_for_status()
    assert checked.json()['data']['objective']['status'] == 'verified'
    prepared = await mutate('review_plan_prepared')
    prepared.raise_for_status()
    assert (await mutate('mission_completed')).status_code == 409
    task, = prepared.json()['data']['review_plan']['tasks']
    (await mutate('review_decided', review_id=task['id'], decision='approved')).raise_for_status()

    if complete_in_browser is not None:
        await complete_in_browser(sid)
    else:
        (await mutate('mission_completed')).raise_for_status()
    closed = await snapshot()
    assert closed['status'] == 'completed' and closed['completion_state'] == 'verified' and not closed['completion_blockers']
    assert closed['completion']['evidence_references'] == [evidence_id]
    assert (await mutate('mission_reopened')).status_code == 409
    assert (await mutate('discussion_added', text='Attempt to edit a completed mission.')).status_code == 409

    async with async_session() as db:
        row = await db.get(ChatLog, capture)
        original_content = row.content
        row.content = 'Substituted metadata in the disposable fixture'
        await db.commit()
    try:
        changed = await snapshot()
        assert changed['status'] == 'completed' and changed['completion_state'] == 'review_required'
        assert 'objectives_unverified' in changed['completion_blockers']
        assert changed['objectives'][0]['status'] == 'contradicted'
        assert (await mutate('objective_checked', objective_id='archive')).status_code == 409
        assert not changed.get('review_rebuild')
        assert (await snapshot())['revision'] == closed['revision']
        if reopen_in_browser is not None:
            await reopen_in_browser(sid)
        else:
            (await mutate('mission_reopened')).raise_for_status()
        reopened = await snapshot()
        assert reopened['status'] == 'draft' and reopened['completion_state'] == 'reopened'
        assert reopened['completion']['reopen_cause'] == 'verification_changed'
        assert reopened['review_plan']['status'] == 'superseded'
        assert reopened['review_plan']['tasks'][0]['status'] == 'approved'
        history = await client.get(path + '/events', headers=owner)
        history.raise_for_status()
        events = history.json()['events']
        assert [item['type'] for item in events if item['type'] in {'mission_completed', 'mission_reopened'}] == [
            'mission_completed', 'mission_reopened',
        ]
        assert events[-2]['data']['completion'] == closed['completion']
    finally:
        async with async_session() as db:
            row = await db.get(ChatLog, capture)
            row.content = original_content
            await db.commit()
    return {'completed_from_verified_review_and_evidence': True, 'invalid_evidence_reopened': True,
            'original_completion_preserved': True, 'prior_review_preserved': True,
            'completion_requires_explicit_reopen': True}


async def fresh_readback(url: str, owner: dict, expected: dict, *, other: dict | None = None,
                         evidence: tuple[str, str] | None = None) -> None:
    """Verify copied data through the owner API in a new application process."""
    from config.settings import settings

    fresh_app = await asyncio.create_subprocess_exec(
        sys.executable, '-B', '-c', '''
import asyncio, json, sys
from unittest.mock import patch

import httpx
from cryptography.fernet import Fernet

from api.main import app
from config.settings import settings
from memory.database_models import engine

async def inspect():
    owner, expected, other, evidence = json.load(sys.stdin)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://localhost') as client:
            for path, retained in expected.items():
                response = await client.get(path, headers=owner)
                response.raise_for_status()
                assert response.json() == retained, path
                if other is not None:
                    assert (await client.get(path, headers=other)).status_code in {403, 404}, path
            if evidence is not None:
                path, evidence_id = evidence
                async def integrity():
                    response = await client.get(path, headers=owner)
                    response.raise_for_status()
                    return next(node['source_integrity'] for node in response.json()['nodes']
                                if node['id'] == evidence_id)

                assert await integrity() == 'verified'
                original_key = settings.FERNET_KEY
                with patch.object(settings, 'FERNET_KEY', Fernet.generate_key().decode()), \
                        patch.object(settings, 'FERNET_PREVIOUS_KEYS', []):
                    assert await integrity() == 'blocked'
                    with patch.object(settings, 'FERNET_PREVIOUS_KEYS', [original_key]):
                        assert await integrity() == 'verified'
    finally:
        await engine.dispose()

asyncio.run(inspect())
''', env={**os.environ, 'DATABASE_URL': url, 'KALI_AGENT_URL': '', 'LLM_ROUTING': 'cloud',
          'MISSION_REVIEW_QUEUE_ENABLED': str(settings.MISSION_REVIEW_QUEUE_ENABLED),
          'FERNET_PREVIOUS_KEYS': '[]'}, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, errors = await asyncio.wait_for(fresh_app.communicate(json.dumps([owner, expected, other, evidence]).encode()), 30)
    finally:
        if fresh_app.returncode is None:
            fresh_app.kill()
            await fresh_app.wait()
    assert fresh_app.returncode == 0, errors.decode(errors='replace')


def restore_fixture_database(container: str) -> None:
    """Keep the dump and restored database inside the disposable PostgreSQL container."""
    dump = '/tmp/aria-vnext-fixture.dump'
    command('exec', container, 'pg_dump', '-U', ROLE, '-Fc', '-f', dump, DATABASE)
    command('exec', container, 'createdb', '-U', ROLE, RESTORED_DATABASE)
    command('exec', container, 'pg_restore', '-U', ROLE, '--exit-on-error', '-d', RESTORED_DATABASE, dump)


async def exercise(url: str, container: str, output: Path, headed: bool, assets: Path | None,
                   redis_fixture: tuple[str, str] | None = None) -> dict:
    await database_ready(url)
    import tests
    os.environ['FERNET_PREVIOUS_KEYS'] = '[]'
    from config.settings import settings

    settings.DATABASE_URL = url
    settings.KALI_AGENT_URL = ''
    settings.LLM_ROUTING = 'cloud'
    settings.MISSION_REVIEW_QUEUE_ENABLED = redis_fixture is not None
    if redis_fixture:
        settings.REDIS_URL = redis_fixture[1]

    import psutil
    from alembic import command as alembic
    from alembic.config import Config
    from api.main import SERVER_BUILD, app
    from memory.database_models import ChatLog, DecisionLog, PentestSession, User, UserRole, async_session, engine
    from security.credentials import hash_password
    from sqlalchemy import event as sql_event, text
    from sqlalchemy.engine import make_url

    migration = Config('alembic.ini')
    await asyncio.to_thread(alembic.upgrade, migration, '0005')
    password = secrets.token_urlsafe(24)
    legacy_session = str(uuid4())
    legacy_decision = str(uuid4())
    async with async_session() as db:
        account = User(username=USERNAME, password_hash=hash_password(password))
        db.add_all([
            account,
            User(username=USERNAME + '-admin', password_hash=hash_password(password), role=UserRole.ADMIN),
        ])
        await db.flush()
        db.add(PentestSession(id=legacy_session, user_id=account.id, name='Pre-upgrade retained review',
                              target='records.example.test', scope={'targets': ['records.example.test']}))
        await db.flush()
        db.add(DecisionLog(id=legacy_decision, session_id=legacy_session, user_id=account.id,
                           decision_type='pre_upgrade_fixture', metadata_={'record': 'retained-before-vNext'}))
        await db.commit()
    await asyncio.to_thread(alembic.upgrade, migration, 'head')
    async with async_session() as db:
        assert (await db.get(DecisionLog, legacy_decision)).metadata_['record'] == 'retained-before-vNext'
        database_start = (await db.execute(text('SELECT pg_database_size(current_database())'))).scalar_one()

    def route(sid: str) -> str:
        return f'/api/mission/{sid}/cognition'

    timings: list[float] = []

    async def capture_timing(response: httpx.Response) -> None:
        value = response.headers.get('X-ARIA-Handler-Ms')
        if value and response.is_success and '/cognition' in response.request.url.path:
            timings.append(float(value))

    hooks = {'response': [capture_timing]}
    checks = {
        'base_revision': check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        'server_source_build': SERVER_BUILD,
    }
    if assets is not None:
        checks['frontend_shell_sha256'] = sha256((assets / 'index.html').read_bytes()).hexdigest()
        checks['frontend_bundle_sha256'] = sha256(json.dumps({
            str(file.relative_to(assets)): sha256(file.read_bytes()).hexdigest()
            for file in sorted(assets.rglob('*')) if file.is_file()
        }, sort_keys=True).encode()).hexdigest()
    process = psutil.Process()
    process_cpu_start = process.cpu_times()
    host_memory_start = psutil.virtual_memory().used
    psutil.cpu_percent(interval=None)
    started = perf_counter()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url='http://localhost', event_hooks=hooks) as client:
        async def sign_in(name: str) -> dict:
            response = await client.post('/api/login', json={'username': name, 'password': password})
            response.raise_for_status()
            return {'Authorization': 'Bearer ' + response.json()['token']}

        owner = await sign_in(USERNAME)
        other = await sign_in(USERNAME + '-admin')
        client.cookies.clear()
        from integration.vnext_model_acceptance import exercise_provider_policy

        checks['exclusive_provider_policy'] = await exercise_provider_policy(client, owner, other, USERNAME, legacy_session)
        request_id = str(uuid4())
        new_mission = {'name': 'Revue des sauvegardes', 'request_id': request_id}
        created, retried = await asyncio.gather(*(client.post('/api/mission/cognition/sessions', headers=owner,
            json=new_mission) for _ in range(2)))
        assert created.status_code == retried.status_code == 201, (created.text, retried.text)
        assert created.json() == retried.json()
        changed = await client.post('/api/mission/cognition/sessions', headers=owner,
                                    json={**new_mission, 'name': 'Un titre différent'})
        assert changed.status_code == 409, changed.text
        sid = created.json()['session_id']
        path = route(sid)
        initial_events = await client.get(path + '/events', headers=owner)
        initial_events.raise_for_status()
        first, = initial_events.json()['events']
        assert first['type'] == 'mission_created' and first['correlation_id'] == request_id, first
        checks['atomic_mission_creation_with_one_event_for_concurrent_replay'] = True

        for read_path in (path, path + '/events', path + '/graph/asset', path + '/graph/reasoning',
                          path + '/graph/evidence', path + '/models'):
            assert (await client.get(read_path)).status_code == 401, read_path
            assert (await client.get(read_path, headers=other)).status_code in (403, 404), read_path
        checks['anonymous_and_foreign_admin_reads_denied'] = 6

        initial_response = await client.get(path, headers=owner)
        initial_response.raise_for_status()
        assert initial_response.headers['cache-control'] == 'no-store'
        assert initial_response.json()['review_only'] is True
        assert initial_response.json()['event_cursor'] == first['sequence'] == 1
        revision = initial_response.json()['revision']

        async def post(kind: str, expected_revision: int, **values):
            return await client.post(path, headers=owner, json={
                'type': kind, 'request_id': str(uuid4()), 'expected_revision': expected_revision, **values,
            })

        saved_context = {
            'description': 'Vérifier les rapports de restauration et les lacunes de suivi.',
            'language': 'fr', 'known_facts': ['Un rapport de référence existe.'],
            'unknowns': ['Date du dernier contrôle.'],
            'success_criteria': ['Trouver une preuve de la restauration.'],
        }
        update = {'type': 'context_updated', 'request_id': str(uuid4()),
                  'expected_revision': revision, 'context': saved_context}
        foreign_write = await client.post(path, headers=other, json=update)
        assert foreign_write.status_code in (403, 404), foreign_write.text
        checks['foreign_admin_write_denied'] = True
        attempts = await asyncio.gather(*(client.post(path, headers=owner, json=update) for _ in range(2)))
        assert all(response.status_code == 200 for response in attempts), [response.text for response in attempts]
        state = (await client.get(path, headers=owner)).json()
        assert state['context']['description'] == saved_context['description']
        assert state['context']['language'] == 'fr' and state['revision'] == revision + 1, state
        assert state['event_cursor'] == attempts[0].json()['sequence'] == attempts[1].json()['sequence']
        stale = await post('discussion_added', revision, text='Stale revision must be rejected.')
        assert stale.status_code == 409, stale.text
        conflict = await client.post(path, headers=owner, json={**update, 'context': {
            **saved_context, 'description': 'Different content with a previously used request ID.',
        }})
        assert conflict.status_code == 409, conflict.text
        checks['duplicate_and_conflicting_events_reconciled'] = True

        note = 'Consulter les rapports archivés pour la date du contrôle.'
        reads = []

        def record_ledger_read(conn, cursor, statement, parameters, context, executemany):
            if statement.startswith('SELECT') and 'FROM decision_logs' in statement:
                reads.append(' '.join(statement.split()))

        sql_event.listen(engine.sync_engine, 'after_cursor_execute', record_ledger_read)
        try:
            writes = await asyncio.gather(*(post('discussion_added', state['revision'], text=note) for _ in range(2)))
            assert sorted(response.status_code for response in writes) == [200, 409], [r.status_code for r in writes]
            primary_key_reads = sum('decision_logs.id =' in statement for statement in reads)
            indexed_head_shape_reads = sum('ORDER BY' in statement and 'LIMIT' in statement for statement in reads)
            assert (len(reads), primary_key_reads, indexed_head_shape_reads) == (4, 2, 2), reads
            reads.clear()
            late_replay = await client.post(path, headers=owner, json=update)
            late_replay.raise_for_status()
            assert late_replay.json() == {**attempts[0].json(), 'duplicate': True}
            assert len(reads) == 1 and 'decision_logs.id =' in reads[0], reads
        finally:
            sql_event.remove(engine.sync_engine, 'after_cursor_execute', record_ledger_read)

        checks['bounded_cognition_write_reads'] = {
            'concurrent_distinct_writes': [200, 409],
            'primary_key_reads': primary_key_reads, 'limited_head_reads': indexed_head_shape_reads,
            'old_request_replay_reads': len(reads),
        }
        state = (await client.get(path, headers=owner)).json()
        assert state['revision'] == revision + 2 and sum(item['text'] == note for item in state['discussion']) == 1
        await exercise_competing_revision_retry(client, owner)
        checks['competing_revision_retry_reconciled'] = True

        document_text = 'La sauvegarde d’essai date du 3 décembre.\npassword=fixture-document-secret\n'
        document_body = {'name': 'note-archivée.txt', 'language': 'fr', 'text': document_text,
                         'request_id': str(uuid4()), 'expected_revision': state['revision']}
        oversized = await client.post(path + '/documents', headers=owner,
                                      json={**document_body, 'text': 'é' * (32 * 1024)})
        assert oversized.status_code == 422, oversized.text
        oversize_body = await client.post(path + '/documents',
            headers={**owner, 'Content-Type': 'application/json'}, content=b' ' * (32 * 1024 * 6 + 2049))
        assert oversize_body.status_code == 413
        document_write = await client.post(path + '/documents', headers=owner, json=document_body)
        assert document_write.status_code == 201, document_write.text
        attached = document_write.json()
        assert document_text.strip() not in document_write.text
        document = attached['data']['document']
        assert document['sha256'] == sha256(document_text.encode()).hexdigest()
        doc_path = path + '/documents/' + document['id']
        retry = await client.post(path + '/documents', headers=owner, json=document_body)
        assert retry.json() == {**attached, 'duplicate': True}
        invalid_retry = await client.post(path + '/documents', headers=owner, json={**document_body, 'language': 'en'})
        assert invalid_retry.status_code == 409
        assert (await client.get(doc_path)).status_code == 401
        assert (await client.get(doc_path, headers=other)).status_code in (403, 404)
        legacy_log = await client.get(f'/api/pentest/{sid}/decision-log', headers=owner)
        assert legacy_log.status_code == 200 and document['id'] not in legacy_log.text
        preview = await client.get(doc_path, headers=owner)
        assert preview.status_code == 200 and preview.headers['cache-control'] == 'no-store'
        saved_preview = preview.json()
        assert 'sauvegarde d’essai' in saved_preview['preview'] and '[REDACTED]' in saved_preview['preview']
        assert 'fixture-document-secret' not in preview.text
        search_path = doc_path + '/passages'
        matches = await client.post(search_path, headers=owner, json={'query': 'decembre sauvegarde'})
        matches.raise_for_status()
        passage, = matches.json()['passages']
        assert passage['line'] == passage['column'] == 1 and passage['text'] == document_text.splitlines()[0]
        reference = {key: value for key, value in passage.items() if key != 'text'}
        passage_path = search_path + f'/1/1?quote_sha256={reference["sha256"]}'
        passage_view = await client.get(passage_path, headers=owner)
        passage_view.raise_for_status()
        assert passage_view.json()['passage'] == passage
        assert (await client.post(search_path, headers=other, json={'query': 'sauvegarde'})).status_code in (403, 404)
        assert (await client.get(passage_path, headers=other)).status_code in (403, 404)
        private_term = await client.post(search_path, headers=owner, json={'query': 'fixture-document-secret'})
        private_term.raise_for_status()
        assert private_term.json()['passages'] == []
        async with async_session() as db:
            protected = await db.get(DecisionLog, document['id'])
            assert 'fixture-document-secret' not in json.dumps(protected.metadata_)
            original_seal = protected.metadata_
            protected.metadata_ = {'sealed_document': 'corrupted'}
            await db.commit()
        try:
            blocked_preview = await client.get(doc_path, headers=owner)
            assert blocked_preview.status_code == 409 and 'sauvegarde d’essai' not in blocked_preview.text
            assert (await client.get(passage_path, headers=owner)).status_code == 409
        finally:
            async with async_session() as db:
                protected = await db.get(DecisionLog, document['id'])
                protected.metadata_ = original_seal
                await db.commit()
        unknown_citation = await post('context_updated', attached['revision'],
                                      context={**saved_context, 'document_references': [str(uuid4())]})
        assert unknown_citation.status_code == 422
        forged = await post('context_updated', attached['revision'], context={
            **saved_context, 'document_references': [document['id']],
            'document_passages': [{**reference, 'sha256': '0' * 64}],
        })
        assert forged.status_code == 409
        linked = await post('context_updated', attached['revision'],
                            context={**saved_context, 'document_references': [document['id']],
                                     'document_passages': [reference]})
        linked.raise_for_status()
        legacy = await post('context_updated', linked.json()['revision'], context=saved_context)
        legacy.raise_for_status()
        state = (await client.get(path, headers=owner)).json()
        assert state['context']['document_references'] == [document['id']]
        assert state['context']['document_passages'] == [reference]
        assert passage['text'] not in json.dumps(state, ensure_ascii=False)
        assert 'fixture-document-secret' not in json.dumps(state)
        graph = (await client.get(path + '/graph/reasoning', headers=owner)).json()
        assert any(edge['relation'] == 'cites_document' and edge['target'] == 'document:' + document['id']
                   for edge in graph['edges'])
        assert any(edge['relation'] == 'quoted_from' and edge['target'] == 'document:' + document['id']
                   for edge in graph['edges'])
        checks['bounded_document_intake'] = {'encrypted_source_verified_on_read': True, 'redacted_preview': True,
                                             'same_request_replay': True, 'foreign_and_corrupted_source_denied': True,
                                             'context_provenance_preserved': True}
        checks['local_document_passages'] = {'accent_folded_search': True, 'redacted_text_used_for_matching': True,
                                             'forged_anchor_denied': True, 'citation_stores_reference_only': True}
        objective = await post('objective_revised', state['revision'], objective={
            'id': 'restore-evidence', 'title': 'Vérifier la preuve de restauration',
            'criteria': [{'id': 'restore-log', 'statement': 'Rapport enregistré', 'evidence_references': []}],
            'dependencies': [],
        })
        objective.raise_for_status()
        state = (await client.get(path, headers=owner)).json()
        configuration = await post('configure', state['revision'], configuration={
            'model_id': 'fixture/structured-extraction', 'budget_microusd': 0, 'profile': 'assistance',
        })
        configuration.raise_for_status()
        state = (await client.get(path, headers=owner)).json()
        immutable = await post('configure', state['revision'], configuration={
            'model_id': 'fixture/different-extraction', 'budget_microusd': 0, 'profile': 'assistance',
        })
        assert immutable.status_code == 409, immutable.text
        catalog = await client.get(path + '/models', headers=owner)
        assert catalog.status_code == 200 and catalog.json()['state'] == 'unavailable', catalog.text
        checks['fixed_model_selection_and_unconfigured_catalog'] = True

        imported = await client.post(f'/api/mission/{sid}/traffic/import-har',
                                     headers={**owner, 'Content-Type': 'application/har+json'},
                                     content=HAR_FIXTURE.read_bytes())
        imported.raise_for_status()
        capture = imported.json()['capture_ids'][0]
        catalogued = await client.post(f'/api/team/{sid}/evidence', headers=owner, json={
            'request_id': str(uuid4()), 'source_kind': 'chat', 'source_id': capture,
        })
        catalogued.raise_for_status()
        evidence = (await client.get(path + '/graph/evidence', headers=owner)).json()
        evidence_id = catalogued.json()['entity_id']
        assert evidence_id in json.dumps(evidence), evidence
        assert 'Quarterly inventory sample' not in json.dumps(evidence), evidence
        checks['saved_har_catalog_and_evidence_graph'] = True

        application_model = await client.put(f'/api/team/{sid}/research/application-model', headers=owner, json={
            'request_id': str(uuid4()), 'expected_revision': 0,
            'nodes': [{'id': 'archive', 'kind': 'asset', 'label': 'Saved archive', 'evidence_references': [evidence_id]},
                      {'id': 'restore-report', 'kind': 'object', 'label': 'Restore report',
                       'evidence_references': [evidence_id]}],
            'edges': [{'source': 'archive', 'target': 'restore-report', 'relation': 'contains',
                       'condition': 'Listed in the saved record', 'evidence_references': [evidence_id]}],
            'uncertainty': ['Last control date remains unknown'],
        })
        application_model.raise_for_status()
        research_path = f'/api/team/{sid}/research/hypotheses'
        hypothesis_input = {
            'title': 'The report may be a historical copy', 'claim': 'The saved report may predate the latest check',
            'supporting_evidence': [evidence_id], 'alternative_explanations': ['The latest report was retained'],
            'related_assets': ['archive'], 'prerequisites': ['Locate a dated report'],
            'validation_strategy': 'Compare dates in retained records', 'positive_controls': ['Dated archive index'],
            'negative_controls': ['Archive with no report date'], 'confidence': 0.4,
            'uncertainty': ['Date of the latest check is unknown'],
        }
        hypothesis = await client.post(research_path, headers=owner,
                                       json={'request_id': str(uuid4()), 'hypothesis': hypothesis_input})
        hypothesis.raise_for_status()
        hypothesis_node = 'hypothesis:' + hypothesis.json()['data']['id']
        rejected_hypothesis = (await client.post(research_path, headers=owner, json={
            'request_id': str(uuid4()), 'hypothesis': {**hypothesis_input, 'title': 'Rejected archive interpretation'},
        })).raise_for_status().json()['data']
        (await client.post(research_path + f"/{rejected_hypothesis['id']}/transition", headers=owner, json={
            'request_id': str(uuid4()), 'expected_revision': 1, 'state': 'REJECTED',
            'reason': 'Another retained record already settled this interpretation.',
        })).raise_for_status()
        asset = (await client.get(path + '/graph/asset', headers=owner)).json()
        assert asset['edges'] == [{'source': 'asset:archive', 'target': 'asset:restore-report',
                                  'relation': 'contains', 'evidence_references': [evidence_id]}], asset

        goal = await post('objective_revised', state['revision'], objective={
            'id': 'artifact-integrity', 'title': 'Vérifier l’intégrité de la capture archivée',
            'criteria': [{'id': 'har', 'statement': 'Capture intègre', 'check': 'retained_har_integrity',
                          'evidence_references': [evidence_id]}],
        })
        goal.raise_for_status()
        prepared = await post('review_plan_prepared', goal.json()['revision'])
        prepared.raise_for_status()
        original_plan = prepared.json()['data']['review_plan']
        integrity_task = next(task for task in original_plan['tasks'] if task['objective_id'] == 'artifact-integrity')
        assert integrity_task['reasoning_references'] == [hypothesis_node]
        assert list(original_plan['reasoning_context']['items']) == [hypothesis_node]
        research_context = original_plan['reasoning_context']['items'][hypothesis_node]
        assert research_context['state'] == 'unconfirmed' and research_context['evidence_references'] == [evidence_id]
        reasoning = (await client.get(path + '/graph/reasoning', headers=owner)).raise_for_status().json()
        assert {'source': 'local_review:' + integrity_task['id'], 'target': hypothesis_node,
                'relation': 'considers'} in reasoning['edges']
        approved = await post('review_decided', prepared.json()['revision'], review_id=integrity_task['id'],
                              decision='approved')
        approved.raise_for_status()
        if redis_fixture:
            from redis.asyncio import Redis
            from integration.vnext_review_queue import exercise_delivery

            redis_name, redis_url = redis_fixture
            async with Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2) as redis:
                checks['redis_celery_objective_review'] = await exercise_delivery(
                    client, owner, other, path, approved.json()['revision'], redis, redis_name, url, redis_url, output,
                )
        else:
            assessment = await post('objective_checked', approved.json()['revision'], objective_id='artifact-integrity')
            assessment.raise_for_status()
            assert assessment.json()['data']['objective']['status'] == 'verified', assessment.text
        async with async_session() as db:
            saved_capture = await db.get(ChatLog, capture)
            original_content = saved_capture.content
            saved_capture.content = 'Substituted fixture metadata'
            await db.commit()
        corrupt_to_rebuilt_ms = None
        try:
            checked = (await client.get(path, headers=owner)).json()
            changed = next(item for item in checked['objectives'] if item['id'] == 'artifact-integrity')
            assert changed['status'] == 'contradicted', changed
            assert checked['review_plan']['status'] == 'superseded'
            assert any(item['status'] == 'unconfirmed' for item in checked['objectives'])
            observed = (await client.get(path + '/graph/evidence', headers=owner)).json()
            assert next(node for node in observed['nodes'] if node['id'] == evidence_id)['source_integrity'] == 'contradicted'
            if redis_fixture:
                from integration.vnext_review_queue import exercise_integrity_rebuild

                assert not checked.get('review_rebuild')
                revised_plan, corrupt_to_rebuilt_ms = await exercise_integrity_rebuild(
                    client, owner, path, checked['revision'], original_plan, evidence_id, url, redis_fixture[1], output,
                    queued=True,
                )
            else:
                reconsidered = await post('objective_checked', checked['revision'], objective_id='artifact-integrity')
                reconsidered.raise_for_status()
                revised = await post('review_plan_prepared', reconsidered.json()['revision'])
                revised.raise_for_status()
                revised_plan = revised.json()['data']['review_plan']
            assert revised_plan['id'] != original_plan['id']
            assert revised_plan['reflection'] == {'previous_plan_id': original_plan['id'], 'context_changed': False,
                                                  'revised_objectives': [], 'source_changes': [
                {'evidence_reference': evidence_id, 'previous_status': 'verified', 'current_status': 'contradicted'},
            ]}, revised_plan
            replacement = next(task for task in revised_plan['tasks'] if task['objective_id'] == 'artifact-integrity')
            assert replacement['kind'] == 'resolve_evidence_integrity' and replacement['status'] == 'awaiting_review'
            assert not replacement['reasoning_references']
            latest_revision = (await client.get(path, headers=owner)).json()['revision']
            stale_decision = await post('review_decided', latest_revision, review_id=integrity_task['id'],
                                        decision='approved')
            assert stale_decision.status_code == 409, stale_decision.text
        finally:
            async with async_session() as db:
                saved_capture = await db.get(ChatLog, capture)
                saved_capture.content = original_content
                await db.commit()
        checks['verified_artifact_reopened_after_integrity_failure'] = True
        checks['retained_reasoning_lifecycle'] = {'uncited_claim': 'unconfirmed', 'original_integrity': 'verified',
                                                 'changed_integrity': 'contradicted', 'revised_plan': replacement['kind']}
        state = (await client.get(path, headers=owner)).json()
        if redis_fixture:
            restored_plan, repaired_to_rebuilt_ms = await exercise_integrity_rebuild(
                client, owner, path, state['revision'], revised_plan, evidence_id, url, redis_fixture[1], output,
                queued=False,
            )
            assert next(task for task in restored_plan['tasks'] if task['objective_id'] == 'artifact-integrity')[
                'kind'] == 'review_retained_evidence'
            assert list(restored_plan['reasoning_context']['items']) == [hypothesis_node]
            checks['redis_celery_integrity_rebuild'] = {
                'queued_check_rebuilt_invalid_plan_ms': corrupt_to_rebuilt_ms,
                'inline_check_rebuilt_after_repair_ms': repaired_to_rebuilt_ms,
                'check_and_rebuild_events_share_correlation_id': True,
                'read_only_projection_did_not_enqueue': True,
                'replays_did_not_queue_duplicate_work': True,
            }
            state = (await client.get(path, headers=owner)).json()
        checks['local_plan_uses_current_linked_hypotheses'] = {
            'latest_rejected_hypothesis_excluded': True,
            'reasoning_graph_retains_evidence_link': True,
            'linked_claim_stays_unconfirmed': True,
            'invalid_evidence_excludes_link': True,
            'restored_evidence_readds_link_in_queue_run': bool(redis_fixture),
        }

        potential_analysis = {
            'request_id': str(uuid4()), 'expected_revision': state['revision'], 'role': 'planner',
        }
        absent_consent = await client.post(path + '/analysis', headers=owner, json=potential_analysis)
        assert absent_consent.status_code == 422, absent_consent.text
        assert (await client.get(path, headers=owner)).json()['revision'] == state['revision']
        denied_analysis = await client.post(path + '/analysis', headers=owner,
                                            json={**potential_analysis, 'share_description': True})
        assert denied_analysis.status_code == 409, denied_analysis.text
        state = (await client.get(path, headers=owner)).json()
        assert state['analysis_request']['status'] == 'failed' and state['last_analysis'] is None, state
        checks['sharing_consent_and_model_admission_fail_closed'] = True
        history = (await client.get(path + '/events?limit=2', headers=owner)).json()
        assert len(history['events']) == 2, history
        graph = (await client.get(path + '/graph/reasoning', headers=owner)).json()
        assert graph['nodes'] and 'Vérifier la preuve de restauration' in json.dumps(graph, ensure_ascii=False), graph
        assert any(node['kind'] == 'hypothesis' and node['evidence_references'] == [evidence_id]
                   for node in graph['nodes']), graph
        checks['french_context_discussion_objective_and_graph'] = True

        sent = await client.post('/api/kali/execute', headers=owner,
                                 json={'session_id': sid, 'command': 'curl -I https://records.example.test/'})
        assert sent.status_code == 403, sent.text
        checks['direct_operational_request_denied'] = True

        for mutation, status in [('mission_paused', 'paused'), ('mission_resumed', 'active'),
                                 ('mission_cancelled', 'cancelled')]:
            reply = await post(mutation, state['revision'])
            reply.raise_for_status()
            state = (await client.get(path, headers=owner)).json()
            assert state['status'] == status, state
            if status == 'paused':
                denied = await post('discussion_added', state['revision'], text='Paused write should be blocked.')
                assert denied.status_code == 409, denied.text
        assert (await post('mission_resumed', state['revision'])).status_code == 409
        checks['pause_resume_cancel'] = True

        before_restart = state['revision']
        async def graphs() -> dict:
            projections = {}
            for kind in ('asset', 'reasoning', 'evidence'):
                response = await client.get(path + '/graph/' + kind, headers=owner)
                response.raise_for_status()
                projection = projections[kind] = response.json()
                ids = {node['id'] for node in projection['nodes']}
                assert projection['nodes'] and len(ids) == len(projection['nodes']), projection
                assert all({edge['source'], edge['target']} <= ids for edge in projection['edges']), projection
            return projections

        before_graphs = await graphs()
        await engine.dispose()
        recovery_started = perf_counter()
        await asyncio.to_thread(command, 'restart', '-t', '2', container)
        await database_ready(url)
        recovered = (await client.get(path, headers=owner)).json()
        assert recovered['revision'] == before_restart and recovered['status'] == 'cancelled', recovered
        assert recovered['context']['description'] == saved_context['description']
        checks['postgres_restart_recovery_ms'] = round((perf_counter() - recovery_started) * 1000, 2)
        assert recovered['review_plan']['status'] == 'cancelled'
        assert await graphs() == before_graphs
        checks['graph_counts_after_cancel_and_database_restart'] = {
            kind: {'nodes': len(graph['nodes']), 'edges': len(graph['edges'])}
            for kind, graph in before_graphs.items()
        }

        await fresh_readback(url, owner, {
            path: recovered, doc_path: saved_preview, passage_path: passage_view.json(),
            **{path + '/graph/' + kind: graph for kind, graph in before_graphs.items()},
        })
        checks['fresh_application_process_readback'] = True

    from integration.vnext_model_acceptance import exercise_model_path
    async with httpx.AsyncClient(transport=transport, base_url='http://localhost', event_hooks=hooks) as client:
        rebuilt_plan_sid = None
        if redis_fixture:
            from integration.vnext_review_queue import exercise_plan_rebuild

            rebuilt_plan_sid, checks['redis_celery_plan_rebuild'] = await exercise_plan_rebuild(
                client, owner, url, redis_fixture[1], output,
            )

        async def run_model_fixture(inspect_workspace=None, submit_passage=None, approve_budget=None):
            checks['mocked_openrouter_over_durable_sql'] = await exercise_model_path(
                client, owner, USERNAME, other=other, inspect_workspace=inspect_workspace, submit_passage=submit_passage,
                approve_budget=approve_budget)

        async def run_completion_fixture(complete=None, reopen=None):
            checks['evidence_bound_mission_completion'] = await exercise_completion(client, owner, complete, reopen)

        async def run_worker_inventory_fixture(inspect):
            from memory.worker_jobs import worker_jobs
            from security_tools.adapters import contract_digest

            capability = 'semgrep.source.scan.v1'
            advertised = {'protocol': 'aria-jobs-v1', 'idempotency': True, 'cancellation': True,
                          'network_scope': True, 'tools': ['semgrep'], 'typed_adapters': {capability: 1},
                          'typed_registry_sha256': contract_digest(),
                          'typed_profile_pins': {capability: {'declared_version': '1.100.0', 'image_id': 'sha256:' + 'a' * 64}},
                          'typed_image_inventory': {'status': 'checked', 'images': {capability: True}}}
            probe = AsyncMock(return_value=advertised)
            with patch.object(settings, 'KALI_AGENT_URL', 'http://127.0.0.1:1'), \
                    patch.object(worker_jobs.client, 'capabilities', probe):
                await inspect()
            probe.assert_awaited_once_with(include_image_inventory=True)
            checks['workspace_requested_worker_inventory_without_dispatch'] = True

        async def run_research_fixture(inspect_event=None):
            if not rebuilt_plan_sid:
                return
            from integration.vnext_review_queue import exercise_research_events, review_worker

            worker = (review_worker(url, redis_fixture[1], output / 'celery-research-worker.log')
                      if inspect_event is None else nullcontext())
            async with worker:
                checks['research_ledger_plan_events'] = await exercise_research_events(
                    client, owner, rebuilt_plan_sid, inspect_event=inspect_event,
                )

        if headed:
            from integration.mission_browser import loopback_server, with_staged_dashboard
            from integration.vnext_browser import exercise_workspace
            from integration.vnext_review_queue import review_worker

            browser_app = with_staged_dashboard(app, assets) if assets is not None else app
            with patch('api.main.MISSION_CONTROL_BUILD', assets) if assets is not None else nullcontext():
                worker = (review_worker(url, redis_fixture[1], output / 'celery-browser-worker.log')
                          if redis_fixture else nullcontext())
                async with worker:
                    async with loopback_server(browser_app, lifespan='on' if redis_fixture else 'off') as base:
                        checks['visible_chromium'] = await exercise_workspace(
                            base, USERNAME, password, output, retained_sid=sid, queued_checks=bool(redis_fixture),
                            rebuilt_plan_sid=rebuilt_plan_sid,
                            run_model_fixture=run_model_fixture, run_completion_fixture=run_completion_fixture,
                            run_research_fixture=run_research_fixture, run_worker_inventory_fixture=run_worker_inventory_fixture)
        else:
            await run_completion_fixture()
            await run_model_fixture()
            await run_research_fixture()
        if rebuilt_plan_sid:
            from integration.vnext_review_queue import exercise_manual_plan_fallback

            await exercise_manual_plan_fallback(client, owner, rebuilt_plan_sid)
            checks['redis_celery_plan_rebuild']['manual_rebuild_removed_queued_work'] = True

    async with async_session() as db:
        checks['database_size_bytes'] = (await db.execute(text('SELECT pg_database_size(current_database())'))).scalar_one()
        checks['database_revision'] = (await db.execute(text('SELECT version_num FROM alembic_version'))).scalar_one()
    checks['database_growth_bytes'] = checks['database_size_bytes'] - database_start
    await asyncio.to_thread(alembic.downgrade, migration, '0005')
    async with async_session() as db:
        assert (await db.execute(text('SELECT version_num FROM alembic_version'))).scalar_one() == '0005'
        assert (await db.execute(text('SELECT count(*) FROM users'))).scalar_one() == 2
        assert (await db.get(PentestSession, sid)).metadata_['cognition_configured'] is True
        assert (await db.get(DecisionLog, legacy_decision)).metadata_['record'] == 'retained-before-vNext'
    await asyncio.to_thread(alembic.upgrade, migration, 'head')
    async with httpx.AsyncClient(transport=transport, base_url='http://localhost') as client:
        after_rollback = (await client.get(path, headers=owner)).json()
        assert after_rollback['revision'] == before_restart and after_rollback['status'] == 'cancelled'
        retained_paths = (path + '/events', f'/api/mission/{sid}/traffic/captures/{capture}', doc_path, passage_path)
        retained = {}
        for retained_path in retained_paths:
            response = await client.get(retained_path, headers=owner)
            response.raise_for_status()
            retained[retained_path] = response.json()
    checks['schema_round_trip_preserved_records'] = True
    await engine.dispose()

    restore_started = perf_counter()
    await asyncio.to_thread(restore_fixture_database, container)
    restored_url = make_url(url).set(database=RESTORED_DATABASE).render_as_string(hide_password=False)
    await fresh_readback(restored_url, owner, {
        path: after_rollback, **retained, **{path + '/graph/' + kind: graph for kind, graph in before_graphs.items()},
    }, other=other, evidence=(path + '/graph/evidence', evidence_id))
    checks['isolated_backup_restore'] = {
        'elapsed_ms': round((perf_counter() - restore_started) * 1000, 2),
        'owner_snapshot_history_graphs_and_capture_match': True,
        'foreign_admin_denied': True,
        'wrong_key_failed_closed': True,
        'retained_previous_key_verified': True,
    }

    process_cpu_end = process.cpu_times()
    checks['runner_cpu_seconds'] = round(process_cpu_end.user + process_cpu_end.system
                                        - process_cpu_start.user - process_cpu_start.system, 3)
    checks['runner_rss_bytes'] = process.memory_info().rss
    checks['host_cpu_percent'] = psutil.cpu_percent(interval=None)
    checks['host_memory_used_bytes_start'] = host_memory_start
    checks['host_memory_used_bytes_end'] = psutil.virtual_memory().used
    timings.sort()
    checks['cognition_handler_ms'] = {
        'samples': len(timings), 'median': round(median(timings), 2),
        'p95': round(timings[(95 * len(timings) - 1) // 100], 2),
    }
    checks['elapsed_ms'] = round((perf_counter() - started) * 1000, 2)
    checks['paid_model_calls'] = 0
    return checks


def main(output: Path, headed: bool, assets: Path | None, queue: bool = False) -> None:
    output.mkdir(parents=True, exist_ok=True)
    name = 'aria-vnext-db-' + uuid4().hex[:10]
    password = secrets.token_hex(20)
    redis_name = None
    command('run', '--detach', '--rm', '--pull=never', '--name', name, '-p', '127.0.0.1::5432',
            '-e', f'POSTGRES_USER={ROLE}', '-e', 'POSTGRES_PASSWORD', '-e', f'POSTGRES_DB={DATABASE}',
            IMAGE, env={**os.environ, 'POSTGRES_PASSWORD': password})
    try:
        binding = command('port', name, '5432/tcp').stdout.strip()
        address, port = binding.rsplit(':', 1)
        if address != '127.0.0.1' or not port.isdigit() or int(port) < 1024 or port == '15432':
            raise RuntimeError('Unexpected fixture database binding')
        url = f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{port}/{DATABASE}'
        redis_fixture = None
        if queue:
            from integration.vnext_review_queue import REDIS_IMAGE

            redis_candidate = 'aria-vnext-redis-' + uuid4().hex[:10]
            command('run', '--detach', '--pull=never', '--name', redis_candidate, '-p', '127.0.0.1::6379',
                    REDIS_IMAGE, 'redis-server', '--save', '', '--appendonly', 'no')
            redis_name = redis_candidate
            address, port = command('port', redis_name, '6379/tcp').stdout.strip().rsplit(':', 1)
            if address != '127.0.0.1' or not port.isdigit() or int(port) < 1024 or port == '16379':
                raise RuntimeError('Unexpected fixture Redis binding')
            redis_fixture = redis_name, f'redis://127.0.0.1:{port}/0'
        results = asyncio.run(exercise(url, name, output, headed, assets, redis_fixture))
    finally:
        if redis_name:
            command('rm', '--force', redis_name, check=False)
        command('stop', '-t', '2', name)
    result_path = output / 'results.json'
    result_path.write_text(json.dumps(results, indent=2) + '\n')
    print(result_path)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('.local-lab/aria-vnext'))
    parser.add_argument('--headed', action='store_true', help='Run the workspace in visible Chromium')
    parser.add_argument('--assets', type=Path, help='Use a separately staged Mission Control bundle')
    parser.add_argument('--queue', action='store_true', help='Exercise the Fedora Celery worker with disposable Redis')
    args = parser.parse_args()
    main(args.output, args.headed, args.assets, args.queue)
