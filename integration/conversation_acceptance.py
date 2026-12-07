"""Run the conversation-first review workflow in Chromium against disposable PostgreSQL."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from pathlib import Path
from statistics import median
from time import perf_counter
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx

from integration.mission_disposable import HAR_FIXTURE, IMAGE, ROLE, command
from integration.vnext_acceptance import database_ready

DATABASE = 'aria_conversation_fixture'
BRIEF = 'Review the retained backup evidence for the Acme lab VM.'
REVISION = 'Verify the integrity of the retained backup capture.'
OWNER = 'conversation-fixture'
FOREIGN = 'conversation-foreign'
ANALYSIS_BRIEF = ('Review the May backup records. Compare the May restoration logs with the backup register. '
                  'The review is complete when each May backup has a dated restoration log.')
ANALYSIS_OBJECTIVE = 'Compare the May restoration logs with the backup register'
ANALYSIS_CRITERION = 'each May backup has a dated restoration log'
INCOMPLETE_BRIEF = 'Review the retained material. The document range is still undecided.'


async def sign_in(client: httpx.AsyncClient, username: str, password: str) -> tuple[dict, str]:
    session = (await client.post('/api/login', json={'username': username, 'password': password})).raise_for_status().json()
    return {'Authorization': 'Bearer ' + session['token']}, session['user_id']


async def register(client: httpx.AsyncClient, headers: dict, name: str, asset: str) -> tuple[str, dict]:
    created = (await client.post('/api/session/new', headers=headers, json={
        'name': name, 'target': asset,
    })).raise_for_status().json()
    sid = created['session_id']
    profile = {
        'kind': 'private_lab', 'targets': [asset], 'inventory': [asset],
        'ownership_statement': 'This fixture is a simulated inventory record under the test owner.',
        'isolation': {'network_isolated': True, 'description': 'Reserved domain with no remote execution endpoint.'},
        'permitted_capabilities': ['curl'], 'approval': 'all', 'model_sharing': 'deny',
    }
    (await client.put(f'/api/engagements/{sid}/profile', headers=headers, json={
        'expected_revision': 0, 'reason': 'Register the disposable review fixture', 'profile': profile,
    })).raise_for_status()
    return sid, profile


async def browser_review(page, client: httpx.AsyncClient, base: str, owner: dict, foreign: dict, output: Path,
                         reference: str, profile: dict, restart_database: Callable[[], Awaitable[None]]) -> dict:
    from playwright.async_api import expect

    durations = []
    handlers = []
    confirmations = []
    composer = page.get_by_role('textbox', name='Mission message')
    summary = page.locator('.mw-review-summary')
    send = page.get_by_role('button', name='Send', exact=True)
    confirm = page.get_by_role('button', name='Confirm and start review')
    opening = '/api/mission/cognition/conversations'
    await expect(composer).to_be_visible()
    await page.screenshot(path=output / 'conversation-start.png')
    for index in range(5):
        if index:
            await page.get_by_role('button', name='New mission').click()
        started = perf_counter()
        await composer.fill(BRIEF)
        async with page.expect_response(lambda response: response.url.endswith(opening)) as post:
            await send.click()
        response = await post.value
        assert response.status == 201, await response.text()
        sid = (await response.json())['session_id']
        path = f'/api/mission/{sid}/cognition'
        handlers.append(float((await response.all_headers())['x-aria-handler-ms']))
        await expect(summary.get_by_text('Acme Lab VM · Saved scope reference')).to_be_visible()
        await expect(confirm).to_be_visible()
        await expect(page.get_by_role('dialog')).to_have_count(0)
        assert parse_qs(urlsplit(page.url).query)['sid'] == [sid]
        durations.append(round((perf_counter() - started) * 1000, 2))
        if not index:
            await page.screenshot(path=output / 'conversation-summary.png')
        prepared = (await client.get(path, headers=owner)).raise_for_status().json()
        assert prepared['revision'] == 1 and prepared['status'] == 'draft'
        assert prepared['intake']['reference']['session_id'] == reference
        assert prepared['intake']['reference']['source'] == 'saved_scope_record'
        assert prepared['intake']['reference']['asset'] == profile['targets'][0]
        assert prepared['intake']['defaults']['profile'] == 'private_lab'
        assert prepared['review_plan']['status'] == 'current' and prepared['context']['description'] == BRIEF
        if not index:
            graph = (await client.get(path + '/graph/asset', headers=owner)).raise_for_status().json()
            node, = graph['nodes']
            assert node['kind'] == 'asset_reference' and node['source_reference'] == reference
        start_click = perf_counter()
        await confirm.click()
        await expect(page.get_by_role('heading', name='Review progress')).to_be_visible()
        confirmations.append(round((perf_counter() - start_click) * 1000, 2))
        state = (await client.get(path, headers=owner)).raise_for_status().json()
        assert state['status'] == 'active' and state['review_plan']['id'] == prepared['review_plan']['id']
        assert state['configuration']['model_id'] == prepared['intake']['defaults']['model_id']
        assert state['intake']['confirmed_revision'] == 2

    assert (await client.get(path, headers=foreign)).status_code in {403, 404}
    session = (await client.get(f'/api/session/{sid}', headers=owner)).raise_for_status().json()
    assert session['target'] == '' and session['scope']['targets'] == [] and session['scope']['review_only']
    denied = await client.post('/api/execution/proposals', headers=owner, json={
        'session_id': sid, 'command': 'curl -I https://outside.invalid/', 'tool': 'curl',
    })
    assert denied.status_code == 403 and 'limited to retained' in denied.text, denied.text
    sharing_denied = await client.post(path + '/analysis', headers=owner, json={
        'request_id': str(uuid4()), 'expected_revision': state['revision'], 'role': 'planner', 'share_description': True,
    })
    assert sharing_denied.status_code == 403
    assert sharing_denied.json()['detail']['code'] == 'model_provider_sharing_denied'

    original_context = state['context']
    configuration = state['configuration']
    await composer.fill('Change the objective to ' + REVISION)
    await send.click()
    await expect(summary.get_by_text(REVISION, exact=True)).to_be_visible()
    revised = (await client.get(path, headers=owner)).raise_for_status().json()
    assert revised['objectives'][0]['revision'] == 2 and revised['objectives'][0]['title'] == REVISION
    assert revised['configuration'] == configuration and revised['context'] == original_context
    assert revised['review_plan']['id'] != state['review_plan']['id']
    await composer.fill('What evidence is missing?')
    await send.click()
    await expect(page.get_by_text('Link retained evidence to an objective before you check it.', exact=False)).to_be_visible()
    await check_conversation_recovery(page, client, owner, base, sid)

    await page.get_by_role('button', name='Pause', exact=True).click()
    await expect(page.get_by_role('button', name='Resume', exact=True)).to_be_visible()
    await restart_database()
    await page.reload()
    await expect(summary.get_by_text(REVISION, exact=True)).to_be_visible()
    await page.get_by_role('button', name='Resume', exact=True).click()
    await expect(page.get_by_role('button', name='Pause', exact=True)).to_be_visible()
    resumed = (await client.get(path, headers=owner)).raise_for_status().json()
    assert resumed['context'] == original_context and resumed['configuration'] == configuration
    assert resumed['review_plan']['id'] == revised['review_plan']['id']

    dialog = page.get_by_role('dialog')
    archives = page.get_by_role('button', name='HTTP archives', exact=True)
    await archives.click()
    await expect(dialog.get_by_text('No saved HTTP archive captures on this page.')).to_be_visible()
    await dialog.get_by_label('HAR file').set_input_files(HAR_FIXTURE)
    traffic_path = f'/api/mission/{sid}/traffic'
    traffic_url = lambda url: urlsplit(url).path == traffic_path
    import_posts = 0
    catalog_failures = 0

    def record_import_post(req) -> None:
        nonlocal import_posts
        if req.method == 'POST' and urlsplit(req.url).path == traffic_path + '/import-har':
            import_posts += 1

    async def fail_first_catalog_get(route) -> None:
        nonlocal catalog_failures
        assert route.request.method == 'GET'
        catalog_failures += 1
        await route.fulfill(status=503)

    page.on('request', record_import_post)
    await page.route(traffic_url, fail_first_catalog_get, times=1)
    try:
        async with page.expect_response(lambda response: response.url.endswith('/traffic/import-har')) as upload:
            await dialog.get_by_role('button', name='Import HTTP archive').click()
        imported = await upload.value
        assert imported.ok, imported.status
        assert import_posts == 1
        await expect(dialog.get_by_text('2 imported, 0 already saved, 0 skipped.')).to_be_visible()
        await expect(dialog.get_by_label('HAR file')).to_have_value('')
        await expect(dialog.get_by_role('alert')).to_be_visible()
        await expect(dialog.get_by_text('No saved HTTP archive captures on this page.')).to_be_visible()
        await expect(dialog.get_by_role('button', name='Check archive integrity')).to_have_count(0)
        assert catalog_failures == 1
        retry_catalog = dialog.get_by_role('button', name='Load captures', exact=True)
        await expect(retry_catalog).to_be_visible()
        async with page.expect_response(
            lambda response: urlsplit(response.url).path == traffic_path and response.request.method == 'GET'
        ) as retried:
            await retry_catalog.click()
        recovered = await retried.value
        assert recovered.ok, recovered.status
        assert import_posts == 1 and catalog_failures == 1
        await expect(dialog.get_by_text('2 imported, 0 already saved, 0 skipped.')).to_be_visible()
        await expect(dialog.get_by_role('alert')).to_be_hidden()
        await expect(retry_catalog).to_have_count(0)
        await expect(dialog.get_by_role('button', name='Check archive integrity')).to_have_count(2)
    finally:
        page.remove_listener('request', record_import_post)
        await page.unroute(traffic_url, fail_first_catalog_get)
    assert parse_qs(urlsplit(page.url).query)['sid'] == [sid]
    traffic = (await client.get(f'/api/mission/{sid}/traffic', headers=owner)).raise_for_status().json()
    by_method = {item['method']: item for item in traffic['captures']}
    other_capture, capture = by_method['POST']['id'], by_method['GET']['id']
    await page.screenshot(path=output / 'conversation-archive-picker.png')
    await dialog.get_by_role('button', name='Close dialog').click()
    await composer.fill('Draft preserved while evidence arrives')
    await composer.focus()
    (await client.post(f'/api/team/{sid}/evidence', headers=owner, json={
        'request_id': str(uuid4()), 'source_kind': 'chat', 'source_id': other_capture,
    })).raise_for_status()
    await expect(page.get_by_role('heading', name='Recent evidence')).to_be_visible(timeout=12000)
    await expect(page.get_by_text('Retained HTTP archive', exact=False)).to_be_visible()
    await expect(composer).to_have_value('Draft preserved while evidence arrives')
    await expect(composer).to_be_focused()
    await composer.fill('')
    await page.screenshot(path=output / 'conversation-progress.png')

    await archives.click()
    selected = dialog.get_by_role('article').filter(has_text='notes.example.test')
    await expect(selected.get_by_text('GET · 200')).to_be_visible()
    check_started = perf_counter()
    async with page.expect_response(lambda response: response.url.endswith(path) and response.request.method == 'POST') as checked:
        await selected.get_by_role('button', name='Check archive integrity').click()
    receipt = await checked.value
    assert receipt.ok, receipt.status
    await expect(dialog).to_be_hidden()
    await expect(page.get_by_text('1 of 1 verified', exact=True)).to_be_visible()
    check_ms = round((perf_counter() - check_started) * 1000, 2)
    await page.screenshot(path=output / 'conversation-archive-verified.png')
    planned = (await client.get(path, headers=owner)).raise_for_status().json()
    events = (await client.get(f'{path}/events?after={resumed["event_cursor"]}', headers=owner)).raise_for_status().json()
    recorded, = [event for event in events['events'] if event['type'] == 'archive_integrity_requested']
    check = recorded['data']
    evidence = check['evidence']['id']
    assert check['objective']['status'] == 'verified' and check['objective']['title'] == REVISION
    assert check['objective']['criteria'][0]['evidence_references'] == [evidence]
    assert planned['review_plan']['id'] == check['plan_id'] != resumed['review_plan']['id']
    task, = planned['review_plan']['tasks']
    assert task['status'] == 'awaiting_review' and task['evidence_references'] == [evidence]
    await composer.fill('Show progress')
    await send.click()
    await expect(page.get_by_text(
        '1 of 1 objectives verified. The current review plan has decisions awaiting your review.', exact=True,
    )).to_be_visible()
    asked = (await client.get(path, headers=owner)).raise_for_status().json()
    assert asked['review_plan'] == planned['review_plan']
    approved = (await client.post(path, headers=owner, json={
        'type': 'review_decided', 'request_id': str(uuid4()), 'expected_revision': asked['revision'],
        'review_id': task['id'], 'decision': 'approved',
    })).raise_for_status().json()
    assert approved['data']['review']['status'] == 'approved'
    rechecked = (await client.post(path, headers=owner, json={
        'type': 'archive_integrity_requested', 'request_id': str(uuid4()), 'expected_revision': approved['revision'],
        'capture_id': capture,
    })).raise_for_status().json()
    assert rechecked['data']['objective']['status'] == 'verified' and 'evidence' not in rechecked['data']
    current = (await client.get(path, headers=owner)).raise_for_status().json()
    assert current['review_plan']['id'] == planned['review_plan']['id']
    assert current['review_plan']['tasks'][0]['status'] == 'approved'
    await expect(page.get_by_role('button', name='Complete mission', exact=True)).to_be_visible(timeout=12000)
    await page.get_by_role('button', name='Complete mission', exact=True).click()
    await dialog.get_by_role('button', name='Confirm completion').click()
    await expect(page.get_by_text('Completed', exact=True).first).to_be_visible()
    finished = (await client.get(path, headers=owner)).raise_for_status().json()
    assert finished['status'] == 'completed' and finished['completion_state'] == 'verified'
    assert finished['completion']['evidence_references'] == [evidence]
    graph = (await client.get(path + '/graph/evidence', headers=owner)).raise_for_status().json()
    source, = [node for node in graph['nodes'] if node['id'] == evidence]
    assert source['source_reference'] == capture and len(source['hashes']['content_sha256']) == 64
    assert sum(node.get('source_reference') in {other_capture, capture} for node in graph['nodes']) == 2

    await page.get_by_label('Detail level').select_option(label='Expert')
    nav = page.get_by_role('navigation', name='Mission Workspace sections')
    await nav.get_by_role('button', name='Event log').click()
    await expect(page.get_by_role('heading', name='Evidence catalogued')).to_be_visible()
    await expect(page.get_by_role('heading', name='Archive integrity check requested').first).to_be_visible()
    await expect(page.get_by_role('heading', name='Mission completed')).to_be_visible()
    await nav.get_by_role('button', name='Worker status').click()
    await page.get_by_role('button', name='Check worker inventory').click()
    await expect(page.get_by_text('The Kali worker endpoint is missing.', exact=False)).to_be_visible()
    from config.settings import settings
    with patch.object(settings, 'KALI_AGENT_URL', 'http://127.0.0.1:1'):
        await page.get_by_role('button', name='Check worker inventory').click()
        await expect(page.get_by_text('The Control Plane could not reach the Kali worker.', exact=False)).to_be_visible()
    await page.screenshot(path=output / 'conversation-worker-status.png')
    await nav.get_by_role('button', name='Mission settings').click()
    await expect(page.get_by_text('OpenRouter model', exact=True)).to_be_visible()
    await expect(page.get_by_role('heading', name='Analysis budget')).to_be_visible()
    await page.get_by_role('button', name='Switch to light theme').click()
    await nav.get_by_role('button', name='Conversation').click()
    await expect(page.get_by_text('1 of 1 verified', exact=True)).to_be_visible()
    outcome = page.get_by_role('region', name='Review outcome', exact=True)
    await expect(outcome.get_by_role('heading', name=REVISION, exact=True)).to_be_visible()
    await expect(outcome.get_by_text('Source integrity · Verified', exact=True)).to_be_visible()
    await expect(outcome.get_by_text(evidence, exact=True)).to_be_visible()
    await expect(outcome.get_by_text('Captured behavior remains a retained observation.', exact=False)).to_be_visible()
    await page.screenshot(path=output / 'conversation-completed-light.png')

    from memory.database_models import ChatLog, async_session

    async with async_session() as db:
        row = await db.get(ChatLog, capture)
        original_capture_content = row.content
        row.content = 'Disposable fixture with altered metadata after completion'
        await db.commit()
    await page.reload()
    await expect(outcome.get_by_text('The recorded completion needs review against the current evidence.')).to_be_visible()
    await expect(page.get_by_text('Completion needs review', exact=True)).to_have_attribute('data-state', 'stale')
    await expect(outcome.get_by_text('Source integrity · Contradicted', exact=True)).to_be_visible()
    await expect(outcome.get_by_text(evidence, exact=True)).to_be_visible()
    await expect(page.get_by_role('button', name='Reopen for review')).to_be_visible()
    await page.screenshot(path=output / 'conversation-completion-needs-review.png')
    invalidated = (await client.get(path, headers=owner)).raise_for_status().json()
    assert invalidated['completion_state'] == 'review_required' and invalidated['completion'] == finished['completion']
    await page.get_by_role('button', name='Reopen for review').click()
    revision_notice = 'Review reopened. Previous completion was recorded at revision ' + str(finished['completion']['revision']) + '.'
    await expect(page.get_by_text(revision_notice, exact=True)).to_be_visible()
    await restart_database()
    await page.reload()
    await expect(page.get_by_text(revision_notice, exact=True)).to_be_visible()
    reopened = (await client.get(path, headers=owner)).raise_for_status().json()
    assert reopened['completion_state'] == 'reopened' and reopened['review_plan']['status'] == 'superseded'
    assert reopened['completion']['revision'] == finished['completion']['revision']
    assert reopened['objectives'][0]['status'] == 'contradicted'
    await page.screenshot(path=output / 'conversation-reopened.png')

    async with async_session() as db:
        row = await db.get(ChatLog, capture)
        row.content = original_capture_content
        await db.commit()
    await page.get_by_role('button', name='Check evidence', exact=True).click()
    await expect(page.get_by_text('1 of 1 verified', exact=True)).to_be_visible()
    await nav.get_by_role('button', name='Review decisions').click()
    await page.get_by_role('button', name='Prepare review plan').click()
    await expect(page.get_by_text('Awaiting review', exact=True)).to_be_visible()
    replacement = (await client.get(path, headers=owner)).raise_for_status().json()
    new_task, = replacement['review_plan']['tasks']
    assert new_task['id'] != task['id'] and new_task['status'] == 'awaiting_review'
    assert new_task['evidence_references'] == [evidence]
    assert 'review_plan_unverified' in replacement['completion_blockers']
    decision = {'type': 'review_decided', 'expected_revision': replacement['revision'], 'decision': 'approved'}
    old_approval = await client.post(path, headers=owner, json={
        **decision, 'request_id': str(uuid4()), 'review_id': task['id'],
    })
    assert old_approval.status_code in (404, 409)
    (await client.post(path, headers=owner, json={
        **decision, 'request_id': str(uuid4()), 'review_id': new_task['id'],
    })).raise_for_status()
    await page.reload()
    await page.get_by_role('button', name='Complete mission', exact=True).click()
    await dialog.get_by_role('button', name='Confirm completion').click()
    await expect(page.get_by_text('Completed', exact=True).first).to_be_visible()
    recompleted = (await client.get(path, headers=owner)).raise_for_status().json()
    assert recompleted['completion_state'] == 'verified'
    assert recompleted['completion']['revision'] > finished['completion']['revision']
    assert recompleted['completion']['plan_id'] == replacement['review_plan']['id']
    history = (await client.get(f'{path}/events?after={finished["event_cursor"] - 1}', headers=owner)).raise_for_status().json()
    completions = [event['data']['completion'] for event in history['events'] if event['type'] == 'mission_completed']
    assert completions == [finished['completion'], recompleted['completion']]

    return {
        'preparation_browser_ms': durations, 'preparation_median_ms': round(median(durations), 2),
        'preparation_handler_ms': handlers, 'preparation_handler_median_ms': round(median(handlers), 2),
        'confirmation_browser_ms': confirmations, 'confirmation_median_ms': round(median(confirmations), 2),
        'configuration_dialogs': 0, 'opening_messages': 1, 'initial_confirmations': 1,
        'retained_review': {'complete': True, 'evidence_id': evidence, 'capture_id': capture,
                            'content_sha256': source['hashes']['content_sha256'], 'graph_node': source['id'],
                            'archive_selection_to_verified_ms': check_ms,
                            'archive_check_handler_ms': float((await receipt.all_headers())['x-aria-handler-ms'])},
        'checks': ['zero_form_creation', 'owner_saved_scope_binding', 'scope_denial', 'foreign_owner_denial',
                   'linked_scope_sharing_denial', 'evidence_status_reply',
                   'configuration_reuse', 'revision_via_conversation', 'resume_after_postgres_restart', 'live_evidence_and_draft',
                   'conversation_replay_after_lost_note_response', 'event_poll_recovers_committed_cursor_and_draft',
                   'in_conversation_archive_import', 'archive_catalog_retry_preserves_acknowledgement',
                   'archive_check_reuses_unchanged_approval',
                   'evidence_verified_and_completed', 'completion_outcome_tracks_source_integrity',
                   'reopened_review_recovers_with_fresh_decision_after_restart',
                   'events_and_settings', 'missing_kali_message', 'theme_switch'],
    }


async def check_conversation_recovery(page, client: httpx.AsyncClient, owner: dict, base: str, sid: str) -> None:
    """Exercise R15 and R20 against the owner mutation and event routes."""
    from playwright.async_api import expect

    path = f'/api/mission/{sid}/cognition'
    mutation_url = base + path
    composer = page.get_by_role('textbox', name='Mission message')
    send = page.get_by_role('button', name='Send', exact=True)
    interrupted = page.get_by_text('Live updates are interrupted. ARIA will retry.', exact=True)
    note = 'The synthetic backup register includes a dated restoration entry.'
    rendered_note = page.locator('.mw-thread .mw-user-message').get_by_text(note, exact=True)

    async def snapshot() -> dict:
        return (await client.get(path, headers=owner)).raise_for_status().json()

    async def owner_events(after: int) -> dict:
        return (await client.get(f'{path}/events?after={after}', headers=owner)).raise_for_status().json()

    def is_poll(url: str) -> bool:
        parsed = urlsplit(url)
        return parsed.path == path + '/events' and parse_qs(parsed.query).get('limit') == ['1']

    def is_mutation(request) -> bool:
        return request.url == mutation_url and request.method == 'POST'

    def is_post(response) -> bool:
        return is_mutation(response.request)

    await expect(composer).to_have_value('')
    async with page.expect_response(
        lambda response: response.url == mutation_url and response.request.method == 'GET' and response.ok,
    ) as refreshed:
        await page.get_by_role('button', name='Refresh', exact=True).click()
    before = await (await refreshed.value).json()
    cursor = before['event_cursor']
    poll_query = {'limit': ['1'], 'after': [str(cursor)]}
    committed = {}
    poll_faulted = False

    async def lose_receipt(route) -> None:
        if route.request.method != 'POST':
            await route.fallback()
            return
        upstream = await route.fetch(max_redirects=0)
        assert upstream.ok, upstream.status
        committed.update(payload=route.request.post_data_json, receipt=await upstream.json())
        if committed['payload']['text'] == note:
            await page.route(is_poll, interrupt_poll, times=1)
        await route.abort('failed')

    async def interrupt_poll(route) -> None:
        nonlocal poll_faulted
        poll_faulted = True
        await route.fulfill(status=503)

    await composer.fill(note)
    # Match POST separately so that a snapshot GET cannot consume the fault.
    await page.route(mutation_url, lose_receipt)
    try:
        async with (
            page.expect_response(lambda response: is_poll(response.url) and response.status == 503) as failed,
            page.expect_response(lambda response: poll_faulted and is_poll(response.url) and response.ok) as recovered,
        ):
            async with page.expect_event('requestfailed', predicate=is_mutation) as lost:
                await send.click()
            assert (await lost.value).post_data_json == committed['payload']
            await expect(page.get_by_text('The API could not be reached.', exact=True)).to_be_visible()
            await expect(composer).to_have_value(note)
            await expect(rendered_note).to_have_count(0)
            payload, receipt = committed['payload'], committed['receipt']
            assert payload == {
                'type': 'conversation_message', 'text': note, 'request_id': payload['request_id'],
                'expected_revision': before['revision'],
            }
            assert UUID(payload['request_id']).version == 4
            assert receipt['duplicate'] is False and receipt['correlation_id'] == payload['request_id']
            event_page = await owner_events(cursor)
            saved_event, = event_page['events']
            assert saved_event == {key: value for key, value in receipt.items() if key != 'duplicate'}
            assert saved_event['sequence'] == event_page['cursor'] == cursor + 1
            assert saved_event['revision'] == before['revision'] + 1
            assert saved_event['data'] == {'text': note, 'reply': 'note_saved'}
            current = await snapshot()
            assert (current['revision'], current['event_cursor']) == (saved_event['revision'], saved_event['sequence'])
            assert parse_qs(urlsplit((await failed.value).url).query) == poll_query
            await expect(interrupted).to_be_visible()
            await expect(rendered_note).to_have_count(0)
            await expect(composer).to_have_value(note)

        response = await recovered.value
        assert parse_qs(urlsplit(response.url).query) == poll_query
        assert await response.json() == event_page
        await expect(interrupted).to_be_hidden()
        await expect(rendered_note).to_have_count(1)
        await expect(composer).to_have_value(note)
    finally:
        await page.unroute(mutation_url, lose_receipt)
        await page.unroute(is_poll, interrupt_poll)

    async with page.expect_response(is_post) as replay:
        await send.click()
    response = await replay.value
    assert response.ok and response.request.post_data_json == payload
    assert await response.json() == {**receipt, 'duplicate': True}
    await expect(composer).to_have_value('')
    await expect(rendered_note).to_have_count(1)
    assert await owner_events(cursor) == event_page

    # Make the next deliberate submission stale at the server, after the browser binds its revision.
    poll_held = asyncio.Event()
    release_poll = asyncio.Event()

    async def hold_poll(route) -> None:
        poll_held.set()
        await asyncio.wait_for(release_poll.wait(), timeout=10)
        await route.fallback()

    async def pause_before_post(route) -> None:
        if route.request.method == 'POST':
            (await client.post(path, headers=owner, json={
                'type': 'mission_paused', 'expected_revision': saved_event['revision'], 'request_id': str(uuid4()),
            })).raise_for_status()
            await page.route(is_poll, hold_poll, times=1)
        await route.fallback()

    await page.route(mutation_url, pause_before_post)
    try:
        await composer.fill(note)
        async with page.expect_response(is_post) as refused:
            await send.click()
        response = await refused.value
        deliberate = response.request.post_data_json
        assert response.status == 409
        assert deliberate['request_id'] != payload['request_id']
        assert deliberate == {
            **payload, 'request_id': deliberate['request_id'], 'expected_revision': saved_event['revision'],
        }
        await expect(page.get_by_text('Mission changed. Refresh before applying this change.', exact=True)).to_be_visible()
        await expect(composer).to_have_value(note)
        await asyncio.wait_for(poll_held.wait(), timeout=12)
        await page.get_by_role('button', name='Cancel mission', exact=True).click()
        dialog = page.get_by_role('dialog')
        await expect(dialog).to_be_visible()
        async with page.expect_response(lambda response: is_poll(response.url) and response.ok) as blocked:
            release_poll.set()
        response = await blocked.value
        pause_event, = (await response.json())['events']
        assert pause_event['type'] == 'mission_paused'
        async with page.expect_response(lambda response: is_poll(response.url) and response.ok) as after_close:
            await dialog.get_by_role('button', name='Close dialog').click()
        response = await after_close.value
        assert parse_qs(urlsplit(response.url).query)['after'] == [str(saved_event['sequence'])]
        assert (await response.json())['events'] == [pause_event]
    finally:
        release_poll.set()
        await page.unroute(mutation_url, pause_before_post)
        await page.unroute(is_poll, hold_poll)

    resume = page.get_by_role('button', name='Resume', exact=True)
    await expect(resume).to_be_visible(timeout=12000)
    await expect(composer).to_have_count(0)
    async with page.expect_response(is_post) as resumed:
        await resume.click()
    response = await resumed.value
    assert response.ok
    current = await response.json()
    await expect(composer).to_have_value(note)
    async with page.expect_response(is_post) as fresh:
        await send.click()
    response = await fresh.value
    assert response.ok
    submitted = response.request.post_data_json
    assert submitted['request_id'] not in {payload['request_id'], deliberate['request_id']}
    assert submitted == {
        **payload, 'request_id': submitted['request_id'], 'expected_revision': current['revision'],
    }
    await expect(composer).to_have_value('')
    await expect(rendered_note).to_have_count(2)
    accepted = await response.json()
    history = await owner_events(cursor)
    assert [event['type'] for event in history['events']] == [
        'conversation_message', 'mission_paused', 'mission_resumed', 'conversation_message',
    ]
    notes = [event for event in history['events'] if event['type'] == 'conversation_message']
    assert [event['id'] for event in notes] == [saved_event['id'], accepted['id']]
    assert [event['correlation_id'] for event in notes] == [payload['request_id'], submitted['request_id']]

    await composer.fill('Unsubmitted draft from the old mission scope.')
    await page.get_by_role('button', name='New mission', exact=True).click()
    await expect(page.get_by_role('heading', name='Start an investigation')).to_be_visible()
    await expect(composer).to_have_value('')
    await expect(interrupted).to_be_hidden()
    async with page.expect_response(lambda response: is_poll(response.url) and response.ok) as reopened:
        await page.get_by_label('Current mission').select_option(sid)
    response = await reopened.value
    assert parse_qs(urlsplit(response.url).query)['after'] == [str(accepted['sequence'])]
    assert (await response.json())['events'] == []
    await expect(rendered_note).to_have_count(2)
    await expect(composer).to_have_value('')

    # Edit the draft after polling shows the saved note, with its POST receipt still unconfirmed.
    pending_text = 'The synthetic restoration checklist records a file count.'
    edited_text = 'The synthetic restoration checklist records a checksum.'
    messages = page.locator('.mw-thread .mw-user-message')
    pending_note = messages.get_by_text(pending_text, exact=True)
    committed.clear()
    await page.route(mutation_url, lose_receipt)
    try:
        await composer.fill(pending_text)
        async with page.expect_event('requestfailed', predicate=is_mutation) as lost_edit:
            await send.click()
        pending_payload = (await lost_edit.value).post_data_json
        pending_receipt = committed['receipt']
        assert pending_payload == committed['payload']
        assert pending_payload['text'] == pending_text
        assert pending_payload['expected_revision'] == accepted['revision']
        await expect(page.get_by_text('The API could not be reached.', exact=True)).to_be_visible()
        await expect(pending_note).to_have_count(1, timeout=12000)
        await expect(composer).to_have_value(pending_text)
    finally:
        await page.unroute(mutation_url, lose_receipt)

    await composer.fill(edited_text)
    async with page.expect_response(is_post) as edited:
        await send.click()
    response = await edited.value
    edited_payload = response.request.post_data_json
    assert UUID(edited_payload['request_id']).version == 4
    assert edited_payload['request_id'] != pending_payload['request_id']
    assert edited_payload == {
        **pending_payload, 'text': edited_text, 'request_id': edited_payload['request_id'],
        'expected_revision': pending_receipt['revision'],
    }
    assert response.ok, response.status
    edited_receipt = await response.json()
    assert pending_receipt['duplicate'] is edited_receipt['duplicate'] is False
    pending_event, edited_event = (await owner_events(accepted['sequence']))['events']
    assert [pending_event['id'], edited_event['id']] == [pending_receipt['id'], edited_receipt['id']]
    assert pending_event['id'] != edited_event['id']
    assert [pending_event['correlation_id'], edited_event['correlation_id']] == [
        pending_payload['request_id'], edited_payload['request_id'],
    ]
    assert [pending_event['data']['text'], edited_event['data']['text']] == [pending_text, edited_text]
    await expect(pending_note).to_have_count(1)
    await expect(messages.get_by_text(edited_text, exact=True)).to_have_count(1)
    await expect(composer).to_have_value('')


async def check_archive_mission_switch(page) -> str:
    """Exercise R14: switching missions while an archive catalog read is held aborts stale state."""
    from playwright.async_api import Error as PlaywrightError, expect

    next_brief = 'Review the June backup register for the Acme lab VM.'
    old_brief = 'Review the April backup archive for the Acme lab VM.'
    summary = page.locator('.mw-review-summary')
    main = page.locator('#mission-content')
    dialog = page.get_by_role('dialog')
    picker = page.get_by_label('Current mission')

    async def open_active_review(brief: str) -> str:
        await page.get_by_role('button', name='New mission').click()
        composer = page.get_by_role('textbox', name='Mission message')
        await composer.fill(brief)
        async with page.expect_response(lambda response: response.url.endswith('/api/mission/cognition/conversations')) as post:
            await page.get_by_role('button', name='Send', exact=True).click()
        created = await post.value
        assert created.status == 201, await created.text()
        sid = (await created.json())['session_id']
        await expect(summary.get_by_text('Acme Lab VM · Saved scope reference')).to_be_visible()
        await page.get_by_role('button', name='Confirm and start review').click()
        await expect(page.get_by_role('heading', name='Review progress')).to_be_visible()
        return sid

    next_sid = await open_active_review(next_brief)
    old_sid = await open_active_review(old_brief)
    await picker.select_option(next_sid)
    await expect(summary.get_by_text(next_brief, exact=True)).to_be_visible()
    await picker.select_option(old_sid)
    await expect(summary.get_by_text(old_brief, exact=True)).to_be_visible()

    await page.get_by_role('button', name='HTTP archives', exact=True).click()
    await expect(dialog.get_by_text('No saved HTTP archive captures on this page.')).to_be_visible()
    await dialog.get_by_label('HAR file').set_input_files(HAR_FIXTURE)

    old_traffic_path = f'/api/mission/{old_sid}/traffic'
    catalog_held = asyncio.Event()
    release_catalog = asyncio.Event()
    catalog_released = asyncio.Event()

    def old_catalog_get(url: str) -> bool:
        return urlsplit(url).path == old_traffic_path

    async def hold_old_catalog(route) -> None:
        if route.request.method != 'GET':
            await route.continue_()
            return
        catalog_held.set()
        try:
            await asyncio.wait_for(release_catalog.wait(), timeout=10)
            try:
                await route.continue_()
            except PlaywrightError:
                pass
        finally:
            catalog_released.set()

    await page.route(old_catalog_get, hold_old_catalog, times=1)
    try:
        async with page.expect_response(lambda response: response.url.endswith(old_traffic_path + '/import-har')) as upload:
            await dialog.get_by_role('button', name='Import HTTP archive').click()
        imported = await upload.value
        assert imported.ok, imported.status
        await expect(dialog.get_by_text('2 imported, 0 already saved, 0 skipped.')).to_be_visible()
        await asyncio.wait_for(catalog_held.wait(), timeout=10)
        await expect(dialog).to_be_visible()

        await page.go_back()
        await expect(dialog).to_be_hidden()
        assert parse_qs(urlsplit(page.url).query)['sid'] == [next_sid]
        await expect(picker).to_have_value(next_sid)
        await expect(summary.get_by_text(next_brief, exact=True)).to_be_visible()

        release_catalog.set()
        await asyncio.wait_for(catalog_released.wait(), timeout=10)
        await expect(summary.get_by_text(next_brief, exact=True)).to_be_visible()
        await expect(main.get_by_text(old_brief, exact=False)).to_have_count(0)
        old_option = picker.locator(f'option[value="{old_sid}"]')
        await expect(old_option).to_have_count(1)
        await expect(old_option).to_be_enabled()
        await expect(page.get_by_text('2 imported, 0 already saved, 0 skipped.', exact=False)).to_have_count(0)
        await expect(page.get_by_text('notes.example.test', exact=False)).to_have_count(0)
        await expect(page.get_by_text('Retained HTTP archive', exact=False)).to_have_count(0)
        await expect(dialog).to_be_hidden()

        next_traffic_path = f'/api/mission/{next_sid}/traffic'
        async with page.expect_response(
            lambda response: urlsplit(response.url).path == next_traffic_path and response.request.method == 'GET'
        ) as next_catalog:
            await page.get_by_role('button', name='HTTP archives', exact=True).click()
        catalog_response = await next_catalog.value
        assert catalog_response.ok, catalog_response.status
        await expect(dialog).to_be_visible()
        await expect(dialog.get_by_text('No saved HTTP archive captures on this page.')).to_be_visible()
        await expect(dialog.get_by_role('button', name='Check archive integrity')).to_have_count(0)
        await expect(dialog.get_by_text('notes.example.test', exact=False)).to_have_count(0)
        await expect(dialog.get_by_text('2 imported, 0 already saved, 0 skipped.', exact=False)).to_have_count(0)
        await expect(dialog.get_by_role('alert')).to_be_hidden()
        await dialog.get_by_label('HAR file').set_input_files(HAR_FIXTURE)
        async with page.expect_response(lambda response: response.url.endswith(next_traffic_path + '/import-har')) as next_upload:
            await dialog.get_by_role('button', name='Import HTTP archive').click()
        next_imported = await next_upload.value
        assert next_imported.ok, next_imported.status
        await expect(dialog.get_by_text('2 imported, 0 already saved, 0 skipped.')).to_be_visible()
        await expect(dialog.get_by_role('button', name='Check archive integrity')).to_have_count(2)
        await dialog.get_by_role('button', name='Close dialog').click()
        await expect(dialog).to_be_hidden()
    finally:
        release_catalog.set()
        if catalog_held.is_set():
            try:
                await asyncio.wait_for(catalog_released.wait(), timeout=5)
            except TimeoutError:
                pass
        await page.unroute(old_catalog_get, hold_old_catalog)

    return 'mission_switch_discards_delayed_archive_catalog'


async def check_archive_boundary(client: httpx.AsyncClient, owner: dict, foreign: dict, other_capture: str) -> dict:
    from memory.database_models import ChatLog, async_session

    brief = 'Verify the integrity of the retained archive and assess the backup process.'
    opened = (await client.post('/api/mission/cognition/conversations', headers=owner, json={
        'request_id': str(uuid4()), 'message': brief,
    })).raise_for_status().json()
    sid = opened['session_id']
    mission = f'/api/mission/{sid}'
    path = mission + '/cognition'

    async def state() -> dict:
        return (await client.get(path, headers=owner)).raise_for_status().json()

    async def act(kind: str, revision: int, **fields) -> httpx.Response:
        return await client.post(path, headers=owner, json={
            'type': kind, 'request_id': str(uuid4()), 'expected_revision': revision, **fields,
        })

    before = await state()
    imported = (await client.post(mission + '/traffic/import-har', headers={
        **owner, 'Content-Type': 'application/har+json',
    }, content=HAR_FIXTURE.read_bytes())).raise_for_status().json()
    capture = imported['capture_ids'][0]
    action = 'archive_integrity_requested'
    assert (await act(action, before['revision'], capture_id=capture)).status_code == 409
    started = (await act('conversation_review_started', before['revision'])).raise_for_status().json()
    paused = (await act('mission_paused', started['revision'])).raise_for_status().json()
    assert (await act(action, paused['revision'], capture_id=capture)).status_code == 409
    resumed = (await act('mission_resumed', paused['revision'])).raise_for_status().json()
    assert (await act(action, resumed['revision'], capture_id=other_capture)).status_code == 404
    assert (await act(action, started['revision'], capture_id=capture)).status_code == 409
    body = {'type': action, 'request_id': str(uuid4()), 'expected_revision': resumed['revision'], 'capture_id': capture}
    assert (await client.post(path, headers=foreign, json=body)).status_code in {403, 404}
    assert (await state())['revision'] == resumed['revision']
    receipts = [response.raise_for_status().json() for response in await asyncio.gather(
        client.post(path, headers=owner, json=body), client.post(path, headers=owner, json=body),
    )]
    assert sorted(item['duplicate'] for item in receipts) == [False, True]
    assert receipts[0]['id'] == receipts[1]['id'] and receipts[0]['data'] == receipts[1]['data']
    verified = await state()
    primary, local_check = verified['objectives']
    assert primary['title'] == brief and primary == before['objectives'][0]
    assert local_check['status'] == 'verified' and local_check['id'] == receipts[0]['data']['objective']['id']
    assert (await act('mission_completed', verified['revision'])).status_code == 409

    async with async_session() as db:
        row = await db.get(ChatLog, capture)
        row.content = 'Disposable fixture with altered metadata'
        await db.commit()
    result = (await act(action, verified['revision'], capture_id=capture)).raise_for_status().json()
    assert result['data']['objective']['status'] == 'contradicted'
    assert result['data']['invalidated_plan']['cause'] == 'evidence_integrity'
    catalog = (await client.get(f'/api/team/{sid}', headers=owner)).raise_for_status().json()['evidence']
    assert len(catalog) == 1 and catalog[0]['id'] == receipts[0]['data']['evidence']['id']
    return {'before_confirmation_denied': True, 'paused_denied': True, 'foreign_owner_denied': True,
            'cross_mission_capture_denied': True, 'stale_write_denied': True,
            'concurrent_retry_single_receipt': True, 'general_objective_stays_unconfirmed': True,
            'tampered_source_contradicted': True}


async def check_resolution(page, client: httpx.AsyncClient, owner: dict, reference: str, profile: dict,
                           base: str, output: Path) -> list[str]:
    from playwright.async_api import expect

    opening = '/api/mission/cognition/conversations'
    for brief in ('Review evidence for the Foreign Lab VM.', 'Review evidence for my registered lab VM named Missing.'):
        denied = (await client.post(opening, headers=owner, json={
            'request_id': str(uuid4()), 'message': brief,
        })).raise_for_status().json()
        unresolved = (await client.get(f"/api/mission/{denied['session_id']}/cognition", headers=owner)).raise_for_status().json()
        assert unresolved['intake']['state'] == 'target_needed' and 'reference' not in unresolved['intake']

    await register(client, owner, 'Beta Lab VM', 'beta.lab')
    await page.get_by_label('Detail level').select_option(label='Simple')
    await page.get_by_role('button', name='New mission').click()
    compose = page.get_by_role('textbox', name='Mission message')
    await compose.fill('Review backup evidence for my registered lab VM.')
    await compose.press('Enter')
    await expect(page.get_by_text('Which saved asset should this review use?')).to_have_count(1)
    await expect(page.get_by_role('button', name='Confirm and start review')).to_have_count(0)
    await page.screenshot(path=output / 'conversation-clarification.png')
    await compose.fill('Use Beta Lab VM')
    await compose.press('Enter')
    await expect(page.get_by_text('Beta Lab VM · Saved scope reference')).to_be_visible()
    await expect(page.get_by_role('button', name='Confirm and start review')).to_be_visible()

    await page.get_by_role('button', name='New mission').click()
    committed = {}

    async def interrupt(route):
        response = await route.fetch()
        assert response.status == 201
        committed.update(payload=route.request.post_data_json, session=await response.json())
        await route.fulfill(status=503)

    await page.route(base + opening, interrupt, times=1)
    await compose.fill('Review the retained quarterly backup report.')
    await compose.press('Enter')
    await expect(page.get_by_text('The API is temporarily unavailable.')).to_be_visible()
    async with page.expect_response(lambda response: response.url.endswith(opening)) as replay:
        await page.get_by_role('button', name='Send', exact=True).click()
    response = await replay.value
    assert response.status == 201 and await response.json() == committed['session']
    assert response.request.post_data_json == committed['payload']

    payload = {'request_id': str(uuid4()), 'message': BRIEF}
    left, right = await asyncio.gather(*(client.post(opening, headers=owner, json=payload) for _ in range(2)))
    assert (left.status_code, right.status_code) == (201, 201) and left.json() == right.json()
    changed = await client.post(opening, headers=owner, json={**payload, 'message': BRIEF + ' Different request.'})
    assert changed.status_code == 409
    path = f"/api/mission/{left.json()['session_id']}/cognition"
    initial = (await client.get(path, headers=owner)).raise_for_status().json()
    assert initial['revision'] == 1
    update = await client.put(f'/api/engagements/{reference}/profile', headers=owner, json={
        'expected_revision': 1, 'reason': 'Fixture scope revocation',
        'profile': {**profile, 'targets': ['replacement.lab'], 'inventory': ['replacement.lab']},
    })
    update.raise_for_status()
    denied = await client.post(path, headers=owner, json={
        'type': 'conversation_review_started', 'request_id': str(uuid4()), 'expected_revision': initial['revision'],
    })
    assert denied.status_code == 409 and 'saved scope changed' in denied.text.lower()
    await page.goto(base + '/mission-workspace?sid=' + left.json()['session_id'])
    await expect(page.get_by_text('The saved scope changed.', exact=False)).to_be_visible()
    await page.get_by_role('button', name='Review evidence only').click()
    await expect(page.get_by_role('button', name='Confirm and start review')).to_be_visible()
    await page.get_by_role('button', name='Cancel mission').click()
    await page.get_by_role('button', name='Confirm cancellation').click()
    await expect(page.get_by_text('Cancelled', exact=True).first).to_be_visible()
    assert (await client.get(path, headers=owner)).raise_for_status().json()['status'] == 'cancelled'
    return ['unregistered_and_foreign_assets_unresolved', 'single_target_clarification',
            'browser_retry_after_committed_intake', 'concurrent_idempotent_intake', 'changed_scope_requires_confirmation',
            'explicit_evidence_only_recovery', 'stop_review']


async def model_failure_contract(client: httpx.AsyncClient, owner: dict, owner_id: str,
                                 inspect_recovery: Callable[[str], Awaitable[None]]) -> dict:
    """Inject a provider response while retaining the real API and accounting ledger."""
    from llm.pool_manager import pool_manager
    from memory.database_models import UserAPIKey, async_session

    model = 'fixture/context-reader'
    secret = secrets.token_urlsafe(24)
    async with async_session() as db:
        db.add(UserAPIKey(user_id=owner_id, provider='openrouter', encrypted_key=pool_manager.encrypt_key(secret)))
        await db.commit()
    created = (await client.post('/api/mission/cognition/conversations', headers=owner, json={
        'message': 'Review the saved backup report.', 'request_id': str(uuid4()),
    })).raise_for_status().json()
    sid = created['session_id']
    path = f'/api/mission/{sid}/cognition'
    budget_path = f'/api/team/{sid}/model-budget'

    async def state():
        return (await client.get(path, headers=owner)).raise_for_status().json()

    async def action(kind, **fields):
        return (await client.post(path, headers=owner, json={
            'type': kind, 'request_id': str(uuid4()), 'expected_revision': (await state())['revision'], **fields,
        })).raise_for_status().json()

    await action('configure', configuration={'model_id': model, 'budget_microusd': 50_000, 'profile': 'audit'})
    assert (await state())['status'] == 'draft'
    await action('conversation_review_started')
    baseline = await state()
    assert baseline['configuration']['model_id'] == model
    wire_calls = []
    pricing = {'prompt': '0.00000008', 'completion': '0.00000009'}
    parameters = ['response_format', 'structured_outputs', 'temperature', 'max_tokens']
    catalog = {'id': model, 'name': 'Fixture context reader', 'context_length': 32000,
               'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
               'supported_parameters': parameters, 'pricing': pricing}

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.host == 'openrouter.ai' and request.headers['Authorization'] == 'Bearer ' + secret
        if request.method == 'GET':
            if request.url.path == '/api/v1/key':
                return httpx.Response(200, json={'data': {}})
            if request.url.path == '/api/v1/models/user':
                return httpx.Response(200, json={'data': [catalog]})
            assert request.url.path == f'/api/v1/models/{model}/endpoints'
            return httpx.Response(200, json={'data': {'id': model, 'endpoints': [{
                'tag': 'fixture/runtime', 'status': 0, 'supported_parameters': parameters, 'pricing': pricing,
            }]}})
        assert request.method == 'POST' and request.url.path == '/api/v1/chat/completions'
        body = json.loads(request.content)
        assert body['model'] == model and body['provider']['allow_fallbacks'] is False and 'tools' not in body
        wire_calls.append(body['model'])
        return httpx.Response(429, headers={'Retry-After': '7'}, json={'error': {'code': 429}})

    async def budget(max_tokens, tariff):
        current = (await client.get(budget_path, headers=owner)).raise_for_status().json()
        return (await client.put(budget_path, headers=owner, json={
            'expected_revision': current['revision'], 'max_calls': 1, 'max_tokens': max_tokens,
            'max_cost_microusd': 50_000, 'tariffs': [tariff],
        })).raise_for_status().json()

    async def request_analysis():
        return await client.post(path + '/analysis', headers=owner, json={
            'request_id': str(uuid4()), 'expected_revision': (await state())['revision'],
            'role': 'planner', 'share_description': True,
        })

    http_client = httpx.AsyncClient
    with patch('llm.openrouter_client.httpx.AsyncClient',
               side_effect=lambda *args, **kwargs: http_client(*args, transport=httpx.MockTransport(respond), **kwargs)):
        with patch.object(pool_manager, '_find_best_key', return_value=None):
            exhausted = await request_analysis()
        assert exhausted.json()['detail']['code'] == 'all_exhausted' and not wire_calls
        exhausted_state = (await state())['analysis_request']
        assert exhausted_state['status'] == 'failed' and 'No usable provider key remains' in exhausted_state['message']
        empty_budget = (await client.get(budget_path, headers=owner)).raise_for_status().json()
        assert not empty_budget['attempts'] and empty_budget['usage'].get('calls', 0) == 0
        quote = (await client.post(f'/api/team/{sid}/model-tariff/refresh', headers=owner)).raise_for_status().json()
        tariff = {'provider': 'openrouter', 'model': model, 'quote_id': quote['id'],
                  'microusd_per_million': quote['microusd_per_million']}
        await budget(1, tariff)
        refused = await request_analysis()
        assert refused.json()['detail']['code'] == 'model_budget_exhausted' and not wire_calls
        await budget(50000, tariff)
        limited = await request_analysis()
        assert limited.json()['detail']['code'] == 'rate_limited' and wire_calls == [model]
        assert 'model accounting' in limited.json()['detail']['message']
    current = await state()
    assert current['analysis_request']['status'] == 'failed' and not current['analyses']
    assert all(current[field] == baseline[field] for field in ('context', 'objectives', 'intake', 'configuration', 'review_plan'))
    budget_state = (await client.get(budget_path, headers=owner)).raise_for_status().json()
    usage = budget_state['usage']
    assert usage['calls'] == 1 and usage['reported_cost_microusd'] == usage['reported_tokens'] == 0
    assert usage['stopped'] and usage['stop_reason'] == 'unknown_usage'
    attempt, = budget_state['attempts']
    await inspect_recovery(sid)
    blocked = await client.post(budget_path + '/resume', headers=owner, json={'reason': 'Test premature resume'})
    assert blocked.status_code == 409 and blocked.json()['detail']['code'] == 'unsettled_attempts'
    reconciled = (await client.post(budget_path + '/reconcile', headers=owner, json={
        'attempt_id': attempt['id'], 'method': 'reserved', 'reason': 'Fixture 429 did not include a generation receipt.',
    })).raise_for_status().json()
    proof = reconciled['reconciliation']
    assert proof['confirmed_tokens'] is None and proof['confirmed_cost_microusd'] is None
    assert proof['estimated_tokens'] == usage['reserved_tokens']
    assert proof['estimated_cost_microusd'] == usage['reserved_cost_microusd']
    assert proof['resumed'] and not reconciled['usage']['stopped'] and reconciled['usage']['calls'] == 1
    return {'transport': 'scripted OpenRouter HTTP 429', 'outbound_attempts': len(wire_calls),
            'budget_refused_before_provider': True, 'key_exhaustion_refused_without_reservation': True,
            'used_same_selected_model': True, 'usage_after_429': usage,
            'recovery_visible_in_conversation': True, 'reconciled_at_reservation': True,
            'recovery': {'estimated_tokens': proof['estimated_tokens'],
                                                          'estimated_cost_microusd': proof['estimated_cost_microusd']}}


async def model_adoption_contract(page, client: httpx.AsyncClient, owner: dict, owner_id: str, other_owner: dict,
                                  output: Path, key_file: Path | None) -> dict:
    """Exercise one revision-bound adoption through the normal consent and accounting paths."""
    from playwright.async_api import expect

    from config.settings import settings
    from llm.pool_manager import pool_manager
    from memory.database_models import UserAPIKey, async_session

    model = 'deepseek/deepseek-v4.1-flash-1017' if key_file else 'fixture/context-reader'
    secret = key_file.read_text().strip() if key_file else secrets.token_urlsafe(24)
    if key_file:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as gateway:
            reply = await gateway.get('https://openrouter.ai/api/v1/key', headers={'Authorization': 'Bearer ' + secret})
        key_info = reply.raise_for_status().json()['data']
        if key_info.get('limit') != 2 or not 0 < (key_info.get('limit_remaining') or 0) <= 2:
            raise RuntimeError('Live acceptance requires the existing $2-capped evaluation credential with remaining credit')
    async with async_session() as db:
        db.add(UserAPIKey(user_id=owner_id, provider='openrouter', encrypted_key=pool_manager.encrypt_key(secret)))
        await db.commit()

    model_posts = []
    pricing = {'prompt': '0.00000008', 'completion': '0.00000009'}
    parameters = ['response_format', 'structured_outputs', 'temperature', 'max_tokens']
    catalog = {'id': model, 'name': 'Fixture context reader', 'context_length': 32000,
               'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
               'supported_parameters': parameters, 'pricing': pricing}

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.host == 'openrouter.ai' and request.headers['Authorization'] == 'Bearer ' + secret
        if request.method == 'GET':
            metadata = {'/api/v1/key': {}, '/api/v1/models/user': [catalog], f'/api/v1/models/{model}/endpoints': {
                'id': model, 'endpoints': [{'tag': 'fixture/runtime', 'status': 0,
                                            'supported_parameters': parameters, 'pricing': pricing}],
            }}
            return httpx.Response(200, json={'data': metadata[request.url.path]})
        assert request.method == 'POST' and request.url.path == '/api/v1/chat/completions'
        body = json.loads(request.content)
        assert body['model'] == model and body['provider']['allow_fallbacks'] is False and 'tools' not in body
        excerpt = json.loads(body['messages'][1]['content'].splitlines()[1])['operator_excerpt']
        assert excerpt in {ANALYSIS_BRIEF, INCOMPLETE_BRIEF}
        model_posts.append(excerpt)
        extraction = {'language': 'en', 'intent': 'Review the May backup records.',
                      'objectives': [ANALYSIS_OBJECTIVE], 'success_criteria': [ANALYSIS_CRITERION],
                      'stated_facts': [], 'uncertainties': [], 'environment': [], 'claimed_scope': [],
                      'restrictions': [], 'resources': [], 'clarifications': ['authorization']}
        if excerpt == INCOMPLETE_BRIEF:
            extraction.update(intent='Review the retained material.', objectives=[], success_criteria=[],
                              uncertainties=['The document range is still undecided.'], clarifications=['scope'])
        return httpx.Response(200, json={
            'id': f'gen-fixture-adoption-{len(model_posts)}', 'model': model, 'provider': 'fixture',
            'usage': {'prompt_tokens': 120, 'completion_tokens': 80, 'total_tokens': 200, 'cost': 0.000015},
            'choices': [{'message': {'content': json.dumps(extraction)}, 'finish_reason': 'stop'}],
        })

    http_client = httpx.AsyncClient
    provider = nullcontext() if key_file else patch('llm.openrouter_client.httpx.AsyncClient',
        side_effect=lambda *args, **kwargs: http_client(*args, transport=httpx.MockTransport(respond), **kwargs))
    async def analyze_brief(brief: str):
        await page.get_by_role('textbox', name='Mission message').fill(brief)
        await page.get_by_role('button', name='Send', exact=True).click()
        await page.get_by_role('button', name='Confirm and start review').click()
        analyze = page.get_by_role('button', name='Analyze brief with OpenRouter')
        await expect(analyze).to_be_visible()
        sid, = parse_qs(urlsplit(page.url).query)['sid']
        path = f'/api/mission/{sid}/cognition'
        budget_path = f'/api/team/{sid}/model-budget'

        baseline = (await client.get(path, headers=owner)).raise_for_status().json()
        assert baseline['configuration']['model_id'] == model
        quote = (await client.post(f'/api/team/{sid}/model-tariff/refresh', headers=owner)).raise_for_status().json()
        budget = (await client.get(budget_path, headers=owner)).raise_for_status().json()
        (await client.put(budget_path, headers=owner, json={
            'expected_revision': budget['revision'], 'max_calls': 1, 'max_tokens': 50_000, 'max_cost_microusd': 50_000,
            'tariffs': [{'provider': 'openrouter', 'model': model, 'quote_id': quote['id'],
                         'microusd_per_million': quote['microusd_per_million']}],
        })).raise_for_status()
        await analyze.click()
        dialog = page.get_by_role('dialog')
        await expect(dialog.get_by_text(brief, exact=True)).to_be_visible()
        share = dialog.get_by_label('Share this description with OpenRouter')
        await expect(share).not_to_be_checked()
        await share.check()
        analysis_started = perf_counter()
        async with page.expect_response(lambda response: response.url.endswith(path + '/analysis'), timeout=95000) as pending:
            await dialog.get_by_role('button', name='Send description for analysis').click()
        result = await pending.value
        analysis_ms = round((perf_counter() - analysis_started) * 1000, 2)
        return path, budget_path, baseline, quote, result.status, analysis_ms

    with patch.object(settings, 'OPENROUTER_MODEL', model), provider:
        path, budget_path, baseline, quote, response_status, analysis_ms = await analyze_brief(ANALYSIS_BRIEF)
        old_plan = baseline['review_plan']['id']
        dialog = page.get_by_role('dialog')

        async def state() -> dict:
            return (await client.get(path, headers=owner)).raise_for_status().json()

        analyzed = await state()
        budget = (await client.get(budget_path, headers=owner)).raise_for_status().json()
        usage = budget['usage']
        attempt = next(iter(budget['attempts']), {})
        analysis = analyzed['analyses'].get('planner', {})
        outcome = {'transport': 'live OpenRouter' if key_file else 'scripted OpenRouter',
                   'http_status': response_status, 'model': model, 'endpoint': quote['endpoint'], 'usage': usage,
                   'quoted_endpoints': quote['endpoints'],
                   'error_code': (analyzed.get('analysis_request') or {}).get('code'),
                   'attempt_error_code': attempt.get('error_code'),
                   'provider_error': attempt.get('provider_error'),
                   'analysis_browser_ms': analysis_ms, 'timings': attempt.get('timings'),
                   'objective_quotes': analysis.get('extraction', {}).get('objectives', []),
                   'criterion_quotes': analysis.get('extraction', {}).get('success_criteria', []),
                   'provider_generation_id': (attempt.get('provider_usage') or {}).get('id')}
        (output / 'analysis-outcome.json').write_text(json.dumps(outcome, indent=2) + '\n')
        assert analyzed['objectives'] == baseline['objectives'] and analyzed['review_plan']['id'] == old_plan
        assert response_status == 200, outcome
        assert usage['calls'] == 1 and (key_file or model_posts == [ANALYSIS_BRIEF])
        assert outcome['provider_generation_id'] and attempt['state'] == 'succeeded', outcome
        assert not usage['stopped'] and usage['unknown_usage_calls'] == usage['unknown_cost_calls'] == 0, outcome
        assert usage['reported_tokens'] > 0 and usage['reported_cost_microusd'] >= 0, outcome
        await page.get_by_role('button', name='Review objective suggestions').click()
        await expect(dialog.locator('.mw-analysis-preview')).to_have_text(ANALYSIS_BRIEF)
        title = next((quote for quote in outcome['objective_quotes'] if ANALYSIS_OBJECTIVE in quote), None)
        criterion = next((quote for quote in outcome['criterion_quotes'] if ANALYSIS_CRITERION in quote), None)
        assert title and criterion, outcome
        await dialog.get_by_label('Suggested objective').select_option(str(outcome['objective_quotes'].index(title)))
        await expect(dialog.locator('mark').first).to_have_text(title)
        await dialog.get_by_label(criterion, exact=True).check()
        await page.screenshot(path=output / 'conversation-analysis-quotes.png')
        adoption_started = perf_counter()
        await dialog.get_by_role('button', name='Apply to objective').click()
        await expect(page.get_by_text('Objective and review plan updated.', exact=True)).to_be_visible()
        adoption_ms = round((perf_counter() - adoption_started) * 1000, 2)
        applied = await state()
        objective, = applied['objectives']
        saved_criterion, = objective['criteria']
        assert objective['title'] == title.strip() and objective['status'] == 'unconfirmed'
        assert saved_criterion['statement'] == criterion.strip() and saved_criterion['check'] == 'human_review'
        assert applied['intake'] == baseline['intake'] and applied['context'] == baseline['context']
        assert applied['review_plan']['reflection']['previous_plan_id'] == old_plan
        assert applied['review_plan']['tasks'][0]['status'] == 'awaiting_review'
        await page.reload()
        await page.get_by_role('button', name='Inspect objective source', exact=True).click()
        await expect(dialog.get_by_text('Adopted from brief revision', exact=False)).to_be_visible()
        await page.screenshot(path=output / 'conversation-adopted-source.png')
        reference = objective['analysis_source']
        archive_path = path + '/analysis/description/planner/' + reference['request_id']
        archive = (await client.get(archive_path, headers=owner)).raise_for_status().json()
        assert archive['historical'] and archive['source']['text'] == ANALYSIS_BRIEF
        assert (await client.get(archive_path, headers=other_owner)).status_code in {403, 404}
        graph = (await client.get(path + '/graph/reasoning', headers=owner)).raise_for_status().json()
        source, = [node for node in graph['nodes'] if node['kind'] == 'adopted_analysis']
        assert source['request_id'] == reference['request_id']
        assert any(edge['target'] == source['id'] and edge['relation'] == 'quoted_from' for edge in graph['edges'])
        final_budget = (await client.get(budget_path, headers=owner)).raise_for_status().json()
        assert final_budget['usage'] == usage
        adoption = {**outcome, 'applied_objective': title, 'applied_criterion': criterion, 'source': reference,
                    'new_plan_awaits_review': True, 'source_available_after_reload': True, 'additional_model_calls': 0,
                    'adoption_browser_ms': adoption_ms}
        if not key_file:
            await dialog.get_by_role('button', name='Close dialog').click()
            await page.get_by_role('button', name='New mission').click()
            incomplete_path, incomplete_budget, original, _, status, _ = await analyze_brief(INCOMPLETE_BRIEF)
            assert status == 200
            summary = page.locator('.mw-review-summary')
            review = summary.get_by_role('button', name='Review brief analysis')
            analyze = summary.get_by_role('button', name='Analyze brief with OpenRouter')
            question = summary.get_by_text('What specific question should this review answer?')
            await expect(question).to_be_visible()
            await expect(summary.get_by_text('What evidence would show the review is complete?')).to_be_visible()
            await expect(summary.get_by_text('Which retained records should this review cover?')).to_be_visible()
            await expect(analyze).to_have_count(0)
            await page.screenshot(path=output / 'conversation-brief-questions.png')
            await review.click()
            await expect(dialog.get_by_text(INCOMPLETE_BRIEF, exact=True)).to_be_visible()
            await dialog.get_by_role('button', name='Close dialog').click()
            incomplete = (await client.get(incomplete_path, headers=owner)).raise_for_status().json()
            assert incomplete['objectives'] == original['objectives']
            previous_plan = incomplete['review_plan']
            old_task, = previous_plan['tasks']
            (await client.post(incomplete_path, headers=owner, json={
                'type': 'review_decided', 'request_id': str(uuid4()), 'expected_revision': incomplete['revision'],
                'review_id': old_task['id'], 'decision': 'approved',
            })).raise_for_status()
            await page.reload()
            await summary.get_by_role('button', name='Update brief').click()
            await dialog.get_by_label('Situation description').fill(ANALYSIS_BRIEF)
            await dialog.get_by_role('button', name='Save context').click()
            await expect(dialog).to_be_hidden()
            await expect(question).to_have_count(0)
            await expect(analyze).to_be_visible()
            await expect(page.get_by_text('Brief and review plan updated.', exact=True)).to_be_visible()
            revised = (await client.get(incomplete_path, headers=owner)).raise_for_status().json()
            assert revised['context']['description'] == ANALYSIS_BRIEF
            plan = revised['review_plan']
            task, = plan['tasks']
            assert plan['status'] == 'current' and plan['reflection']['previous_plan_id'] == previous_plan['id']
            assert plan['reflection']['context_changed'] and task['status'] == 'awaiting_review'
            stale = await client.post(incomplete_path, headers=owner, json={
                'type': 'review_decided', 'request_id': str(uuid4()), 'expected_revision': revised['revision'],
                'review_id': old_task['id'], 'decision': 'approved',
            })
            assert stale.status_code in (404, 409)
            budget = (await client.get(incomplete_budget, headers=owner)).raise_for_status().json()
            assert budget['usage']['calls'] == 1 and model_posts == [ANALYSIS_BRIEF, INCOMPLETE_BRIEF]
            adoption['clarification_contract'] = {'questions_shown': 3, 'calls': 1, 'brief_update_retires_analysis': True,
                                                  'plan_replaced_in_same_write': True, 'old_approval_rejected': True}
    return adoption


async def exercise(url: str, container: str, assets: Path, output: Path, headed: bool, live_key: Path | None) -> dict:
    from cryptography.fernet import Fernet

    os.environ.update(DATABASE_URL=url, SECRET_KEY=secrets.token_hex(32), KALI_AGENT_TOKEN=secrets.token_hex(32),
                      FERNET_KEY=Fernet.generate_key().decode(), FERNET_PREVIOUS_KEYS='[]', KALI_AGENT_URL='',
                      MISSION_REVIEW_QUEUE_ENABLED='false', REDIS_URL='redis://127.0.0.1:1/0',
                      NO_PROXY='127.0.0.1,localhost')
    await database_ready(url)
    from alembic import command as migrations
    from alembic.config import Config
    from playwright.async_api import async_playwright, expect
    from sqlalchemy import func, select

    from api.main import SERVER_BUILD, app
    from integration.mission_browser import loopback_server, with_staged_dashboard
    from memory.database_models import DecisionLog, User, async_session, engine
    from security.credentials import hash_password

    async def restart_database() -> None:
        await engine.dispose()
        await asyncio.to_thread(command, 'restart', '-t', '2', container)
        await database_ready(url)

    await asyncio.to_thread(migrations.upgrade, Config('alembic.ini'), 'head')
    password = secrets.token_urlsafe(24)
    async with async_session() as db:
        db.add_all(User(username=name, password_hash=hash_password(password)) for name in (OWNER, FOREIGN))
        await db.commit()
    errors: list[str] = []
    with patch('api.main.MISSION_CONTROL_BUILD', assets):
        async with loopback_server(with_staged_dashboard(app, assets)) as base, async_playwright() as playwright:
            async with httpx.AsyncClient(base_url=base, trust_env=False) as client:
                owner, owner_id = await sign_in(client, OWNER, password)
                foreign, foreign_id = await sign_in(client, FOREIGN, password)
                reference, profile = await register(client, owner, 'Acme Lab VM', 'acme.lab')
                await register(client, foreign, 'Foreign Lab VM', 'foreign.lab')
                browser = await playwright.chromium.launch(headless=not headed, chromium_sandbox=True,
                                                           args=['--disable-background-networking'])
                try:
                    page = await browser.new_page(viewport={'width': 1440, 'height': 960},
                                                  reduced_motion='reduce', color_scheme='dark')
                    await page.route('**/*', lambda route: route.continue_()
                                     if route.request.url.startswith(base + '/') else route.abort())
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    await page.goto(base + '/login')
                    await page.get_by_label('Username').fill(OWNER)
                    await page.get_by_label('Password').fill(password)
                    await page.get_by_role('button', name='Sign In').click()
                    result = await browser_review(page, client, base, owner, foreign, output, reference, profile,
                                                  restart_database)
                    result['checks'].append(await check_archive_mission_switch(page))
                    result['archive_boundaries'] = await check_archive_boundary(
                        client, owner, foreign, result['retained_review']['capture_id'],
                    )
                    result['checks'].extend(await check_resolution(page, client, owner, reference, profile, base, output))
                    result.update(browser=browser.version, headed=headed, server_build=SERVER_BUILD, page_errors=errors)
                    async with async_session() as db:
                        counts = {}
                        for kind in ('model_attempt', 'worker_job'):
                            counts[kind] = await db.scalar(select(func.count(DecisionLog.id)).where(DecisionLog.decision_type == kind))
                    assert not errors and counts == {'model_attempt': 0, 'worker_job': 0}, (errors, counts)
                    async def inspect_recovery(sid: str) -> None:
                        await page.goto(f'{base}/mission-workspace?sid={sid}')
                        await expect(page.get_by_text('OpenRouter rate-limited the request.', exact=False)).to_be_visible()
                        await page.screenshot(path=output / 'conversation-model-recovery.png')
                        await page.get_by_role('button', name='Review model accounting').click()
                        await expect(page.get_by_role('heading', name='Analysis budget')).to_be_visible()
                        await expect(page.get_by_text('Unknown usage', exact=False)).to_be_visible()

                    result['provider_failure_contract'] = await model_failure_contract(
                        client, owner, owner_id, inspect_recovery,
                    )
                    analysis_page = await browser.new_page(viewport={'width': 1440, 'height': 960},
                                                           color_scheme='dark', reduced_motion='reduce')
                    await analysis_page.route('**/*', lambda route: route.continue_()
                                              if route.request.url.startswith(base + '/') else route.abort())
                    analysis_page.on('pageerror', lambda error: errors.append(str(error)))
                    await analysis_page.goto(base + '/login')
                    await analysis_page.get_by_label('Username').fill(FOREIGN)
                    await analysis_page.get_by_label('Password').fill(password)
                    await analysis_page.get_by_role('button', name='Sign In').click()
                    result['analysis_adoption'] = await model_adoption_contract(
                        analysis_page, client, foreign, foreign_id, owner, output, live_key,
                    )
                    assert not errors, errors
                    async with async_session() as db:
                        jobs = await db.scalar(select(func.count(DecisionLog.id)).where(DecisionLog.decision_type == 'worker_job'))
                    assert jobs == 0
                finally:
                    await browser.close()
    await engine.dispose()
    return {**result, 'local_review_ledger_counts': counts, 'preparation_provider_tokens': 0}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--headed', action='store_true')
    parser.add_argument('--live-evaluation-key', type=Path, help='Allow one budgeted live call using a $2-capped OpenRouter key')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    name = 'aria-conversation-' + uuid4().hex[:8]
    password = secrets.token_hex(20)
    command('run', '--detach', '--rm', '--pull=never', '--name', name, '-p', '127.0.0.1::5432',
            '-e', f'POSTGRES_USER={ROLE}', '-e', 'POSTGRES_PASSWORD', '-e', f'POSTGRES_DB={DATABASE}', IMAGE,
            env={**os.environ, 'POSTGRES_PASSWORD': password})
    try:
        addr, port = command('port', name, '5432/tcp').stdout.strip().rsplit(':', 1)
        if addr != '127.0.0.1' or not port.isdigit() or int(port) < 1024:
            raise RuntimeError('The disposable database did not bind to a random loopback port')
        url = f'postgresql+asyncpg://{ROLE}:{password}@127.0.0.1:{port}/{DATABASE}'
        results = asyncio.run(exercise(url, name, args.assets.resolve(), args.output.resolve(), args.headed,
                                       args.live_evaluation_key))
    finally:
        command('stop', '-t', '2', name)
    report = args.output / 'metrics.json'
    report.write_text(json.dumps(results, indent=2) + '\n')
    print(report)


if __name__ == '__main__':
    main()
