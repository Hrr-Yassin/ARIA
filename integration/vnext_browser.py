"""Use visible Chromium to exercise the defensive workspace against genuine FastAPI."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
import re
from time import perf_counter
from uuid import uuid4

import psutil
from playwright.async_api import async_playwright, expect

InspectMission = Callable[[str], Awaitable[None]]
SubmitPassage = Callable[[str], Awaitable[dict]]
ApproveBudget = Callable[[str, int, int], Awaitable[None]]


async def exercise_workspace(base: str, username: str, password: str, output: Path, *,
                             retained_sid: str | None = None,
                             queued_checks: bool = False,
                             rebuilt_plan_sid: str | None = None,
                             run_model_fixture: Callable[[InspectMission, SubmitPassage, ApproveBudget], Awaitable[None]] | None = None,
                             run_completion_fixture: Callable[[InspectMission, InspectMission], Awaitable[None]] | None = None,
                             run_research_fixture: Callable[[InspectMission], Awaitable[None]] | None = None,
                             run_worker_inventory_fixture: Callable[[Callable[[], Awaitable[None]]], Awaitable[None]] | None = None) -> dict:
    from urllib.parse import parse_qs, urlsplit

    output.mkdir(parents=True, exist_ok=True)
    checks: list[str] = []
    errors: list[str] = []
    descriptions = 'Comparer les rapports de sauvegarde pour identifier les preuves manquantes.'
    started = perf_counter()
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=False, chromium_sandbox=True,
                                                    args=['--disable-background-networking'])
        try:
            context = await browser.new_context(viewport={'width': 1440, 'height': 960},
                                                reduced_motion='reduce', color_scheme='dark')
            await context.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/') else route.abort())
            page = await context.new_page()
            page.on('pageerror', lambda error: errors.append(str(error)))
            await page.goto(base + '/mission-workspace')
            await expect(page).to_have_url(base + '/login?next=workspace')
            await page.get_by_label('Username').fill(username)
            await page.get_by_label('Password').fill(password)
            await page.get_by_role('button', name='Sign In').click()
            await expect(page.get_by_role('heading', name='Start an investigation')).to_be_visible()
            checks.append('sign_in_and_workspace_landing')

            await page.get_by_label('Detail level').select_option(label='Assisted')
            await page.get_by_role('button', name='Create a blank mission').click()
            dialog = page.get_by_role('dialog')
            await dialog.get_by_label('Mission name').fill('Backup evidence review')
            create_path = base + '/api/mission/cognition/sessions'
            first_creation = None

            async def lose_creation_response(route):
                nonlocal first_creation
                first_creation = route.request.post_data_json
                committed = await route.fetch()
                assert committed.status == 201, committed.status
                await route.fulfill(status=503, json={'detail': 'Connection interrupted after saving.'})

            await page.route(create_path, lose_creation_response, times=1)
            await dialog.get_by_role('button', name='Create mission', exact=True).click()
            await expect(dialog.get_by_role('alert')).to_have_text('The API is temporarily unavailable.')
            async with page.expect_response(lambda response: response.url.endswith('/cognition/sessions')
                                            and response.request.method == 'POST') as pending:
                await dialog.get_by_role('button', name='Create mission', exact=True).click()
            response = await pending.value
            assert response.status == 201 and response.request.post_data_json == first_creation, response.status
            sid = (await response.json())['session_id']
            await expect(page.get_by_role('heading', name='Backup evidence review')).to_be_visible()
            await expect(page.get_by_label('Current mission')).to_have_value(sid)
            assert parse_qs(urlsplit(page.url).query)['sid'] == [sid]
            checks.append('mission_creation_and_selection')
            checks.append('committed_creation_retries_with_the_same_request_id')

            await page.get_by_role('button', name='Describe the situation').click()
            await dialog.get_by_label('Situation description').fill(descriptions)
            await dialog.get_by_label('Description language').select_option('fr')
            await dialog.get_by_text('Structure the context').click()
            await dialog.get_by_label('Open questions').fill('Date du dernier contrôle')
            await dialog.get_by_role('button', name='Save context').click()
            await expect(page.get_by_text(descriptions, exact=True)).to_be_visible()
            await expect(page.get_by_text('Operator statement · French')).to_be_visible()
            await expect(page.get_by_text('Date du dernier contrôle', exact=True)).to_be_visible()
            await page.get_by_label('Mission note').fill('Consult the retained audit report.')
            await page.get_by_role('button', name='Save note', exact=True).click()
            await expect(page.get_by_text('Consult the retained audit report.', exact=True)).to_be_visible()
            await page.reload()
            await expect(page.get_by_label('Current mission')).to_have_value(sid)
            await expect(page.get_by_text(descriptions, exact=True)).to_be_visible()
            await expect(page.get_by_text('Consult the retained audit report.', exact=True)).to_be_visible()
            checks.append('french_context_and_note_survive_reload')
            await page.screenshot(path=output / 'vnext-conversation.png')

            await page.get_by_role('button', name='Attach document').click()
            await dialog.get_by_label('Document file').set_input_files({
                'name': 'rapport-sauvegarde.md', 'mimeType': 'text/markdown',
                'buffer': 'Le dernier rapport est archivé.\npassword=only-a-test-value\n'.encode(),
            })
            await dialog.get_by_label('Document language').select_option('fr')
            await dialog.get_by_role('button', name='Save document').click()
            await expect(page.get_by_text('rapport-sauvegarde.md', exact=True)).to_be_visible()
            await page.get_by_role('button', name='Inspect document').click()
            await expect(dialog.get_by_text('Le dernier rapport est archivé.', exact=False)).to_be_visible()
            await expect(dialog.get_by_text('[REDACTED]', exact=False)).to_be_visible()
            await expect(dialog.get_by_text('only-a-test-value', exact=False)).to_have_count(0)
            await page.screenshot(path=output / 'vnext-document-preview.png')
            await dialog.get_by_label('Search this document').fill('archive')
            await dialog.get_by_role('button', name='Find passages').click()
            await expect(dialog.get_by_text('Redacted line 1, column 1', exact=True)).to_be_visible()
            await dialog.get_by_role('button', name='Cite passage').click()
            await expect(dialog.get_by_label('rapport-sauvegarde.md', exact=True)).to_be_checked()
            await dialog.get_by_role('button', name='Save context').click()
            await expect(page.get_by_text('French · Cited in context', exact=True)).to_be_visible()
            await page.reload()
            await expect(page.get_by_text('French · Cited in context', exact=True)).to_be_visible()
            await page.get_by_role('button', name='rapport-sauvegarde.md · Redacted line 1, column 1').click()
            await expect(dialog.get_by_text('Le dernier rapport est archivé.', exact=True)).to_be_visible()
            await page.screenshot(path=output / 'vnext-cited-passage.png')
            await dialog.get_by_role('button', name='Close dialog').click()
            checks.append('french_document_attached_redacted_and_cited_after_reload')
            checks.append('local_accent_insensitive_search_and_exact_passage_readback')

            nav = page.get_by_role('navigation', name='Mission Workspace sections')
            route = f'/api/mission/{sid}/cognition'
            credentials = await page.evaluate("() => localStorage.getItem('pentestai_token')")
            assert credentials
            headers = {'Authorization': 'Bearer ' + credentials}

            async def save_from_another_client(note: str, *, mission_id: str = sid) -> dict:
                target = f'{base}/api/mission/{mission_id}/cognition'
                current = await context.request.get(target, headers=headers)
                assert current.ok
                response = await context.request.post(target, headers=headers, data={
                    'type': 'discussion_added', 'text': note, 'request_id': str(uuid4()),
                    'expected_revision': (await current.json())['revision'],
                })
                assert response.ok
                return await response.json()

            await page.get_by_role('button', name='Edit context', exact=True).click()
            await dialog.get_by_label('Situation description').fill('Unsaved draft for the cursor fixture')
            remote_note = 'Restore integrity follow-up from another client'
            first_event = await save_from_another_client(remote_note)
            await expect(dialog.get_by_label('Situation description')).to_have_value('Unsaved draft for the cursor fixture')
            await dialog.get_by_role('button', name='Close dialog').click()
            await expect(page.get_by_text(remote_note, exact=True)).to_be_visible(timeout=12000)
            await page.get_by_label('Detail level').select_option(label='Expert')
            await nav.get_by_role('button', name='Event log').click()
            await expect(page.get_by_text(first_event['id'], exact=True)).to_have_count(1)

            interrupted = False

            async def interrupt_cursor(route):
                nonlocal interrupted
                interrupted = True
                await route.abort()

            await page.route('**/events?limit=1&after=*', interrupt_cursor, times=1)
            second_event = await save_from_another_client('Second review note after transport interruption')
            await expect(page.get_by_text(second_event['id'], exact=True)).to_have_count(1, timeout=18000)
            await expect(page.get_by_text(first_event['id'], exact=True)).to_have_count(1)
            assert interrupted
            await page.screenshot(path=output / 'vnext-live-event-log.png')
            checks.append('committed_events_catch_up_across_clients_and_transport_failure')
            await page.get_by_label('Detail level').select_option(label='Simple')
            await nav.get_by_role('button', name='Objectives', exact=True).click()

            async def add_goal(title: str, criterion: str) -> None:
                await page.get_by_role('button', name='Add objective').click()
                await dialog.get_by_label('Objective title').fill(title)
                await dialog.get_by_label('Acceptance criterion').fill(criterion)
                await dialog.get_by_role('button', name='Save objective').click()
                await expect(page.get_by_role('heading', name=title, exact=True)).to_be_visible()

            await add_goal('Check archived restore report', 'Locate a dated report')
            await expect(page.get_by_text('Unconfirmed', exact=True)).to_be_visible()
            async with page.expect_response(lambda response: response.url.endswith('/cognition')
                                            and response.request.method == 'POST') as pending:
                await page.get_by_role('button', name='Check evidence').click()
            checked = await pending.value
            expected_kind = 'objective_check_requested' if queued_checks else 'objective_checked'
            assert checked.ok and (await checked.json())['type'] == expected_kind
            await expect(page.get_by_text('Criterion · Unconfirmed', exact=True)).to_be_visible(timeout=12000)
            if queued_checks:
                await expect(page.get_by_text('Evidence check finished', exact=True)).to_be_visible()
                await page.reload()
                await nav.get_by_role('button', name='Objectives', exact=True).click()
                await expect(page.get_by_text('Evidence check finished', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'vnext-queued-evidence-check.png')
                checks.append('redis_celery_evidence_check_completed_and_survived_reload')
            checks.append('objective_and_local_evidence_check')

            await add_goal('Review current retention records', 'Locate the retained item list')
            await add_goal('Check prior sign-off ownership', 'Locate the earlier review sign-off')
            await nav.get_by_role('button', name='Review decisions').click()
            async with page.expect_response(lambda response: response.url.endswith(route)
                                            and response.request.method == 'POST') as pending:
                await page.get_by_role('button', name='Prepare review plan').click()
            prepared = await pending.value
            assert prepared.ok and (await prepared.json())['type'] == 'review_plan_prepared'
            decisions = [
                ('Check archived restore report', 'Approve review', 'Approved', 'Review criteria are clear.'),
                ('Review current retention records', 'Reject review', 'Rejected', 'This duplicate can be dropped.'),
                ('Check prior sign-off ownership', 'Request revision', 'Revision requested', 'Clarify which report to review.'),
            ]
            for title, action, status, reason in decisions:
                card = page.get_by_role('article', name=title)
                await card.get_by_role('button', name=action, exact=True).click()
                await dialog.get_by_label('Decision reason').fill(reason)
                await dialog.get_by_role('button', name='Save decision').click()
                await expect(card.get_by_text(status, exact=True)).to_be_visible()
            await page.reload()
            for title, _, status, reason in decisions:
                card = page.get_by_role('article', name=title)
                await expect(card.get_by_text(status, exact=True)).to_be_visible()
                await expect(card.get_by_text(reason, exact=True)).to_be_visible()
            await expect(page.get_by_role('article', name=decisions[0][0])
                         .get_by_text('Evidence status · Unconfirmed', exact=True)).to_be_visible()
            checks.append('local_review_plan_and_three_durable_decisions_without_model')
            await page.screenshot(path=output / 'vnext-review-decisions.png')

            await nav.get_by_role('button', name='Objectives', exact=True).click()
            await page.get_by_role('button', name='Revise objective').first.click()
            await dialog.get_by_label('Acceptance criterion').fill('Locate a signed, dated report')
            await dialog.get_by_role('button', name='Save objective').click()
            await expect(page.get_by_text('Locate a signed, dated report', exact=True)).to_be_visible()
            await nav.get_by_role('button', name='Review decisions').click()
            await expect(page.get_by_text('Superseded', exact=True)).to_be_visible()
            await page.get_by_role('button', name='Prepare review plan').click()
            await expect(page.get_by_role('heading', name='Plan revision', exact=True)).to_be_visible()
            await expect(page.get_by_role('heading', name='Updated objectives', exact=True)).to_be_visible()
            await expect(page.get_by_role('article', name=decisions[0][0])
                         .get_by_role('button', name='Approve review', exact=True)).to_be_visible()
            checks.append('objective_revision_supersedes_review_plan')
            await page.screenshot(path=output / 'vnext-plan-revision.png')

            await nav.get_by_role('button', name='Mission settings').click()
            await page.get_by_role('button', name='Configure mission').click()
            async with page.expect_response(lambda response: response.url.endswith('/cognition/models')) as pending:
                await dialog.get_by_role('button', name='Browse OpenRouter models').click()
            catalog = await pending.value
            assert catalog.ok and (await catalog.json())['state'] == 'unavailable'
            checks.append('catalog_unavailability_with_no_provider_key')
            await dialog.get_by_label('Review profile').select_option('audit')
            await dialog.get_by_label('OpenRouter model ID').fill('openai/gpt-4.1-mini')
            await dialog.get_by_label('Mission limit in USD').fill('0')
            await dialog.get_by_role('button', name='Save configuration').click()
            await expect(page.get_by_text('openai/gpt-4.1-mini', exact=True)).to_be_visible()
            await expect(page.locator('#mission-content').get_by_text('Audit', exact=True)).to_be_visible()
            ceiling = page.locator('dt').filter(has_text=re.compile(r'^Mission spending ceiling$'))
            await expect(ceiling.locator('xpath=following-sibling::dd[1]')).to_have_text('$0.00')
            checks.append('explicit_model_profile_and_zero_budget_persisted')

            await page.get_by_label('Detail level').select_option(label='Assisted')
            await nav.get_by_role('button', name='Worker status', exact=True).click()
            content = page.locator('#mission-content')
            check_inventory = content.get_by_role('button', name='Check worker inventory')
            await expect(content.get_by_role('heading', name='Worker availability')).to_have_count(0)
            await check_inventory.click()
            await expect(content.get_by_text('Not configured', exact=True)).to_be_visible()
            await expect(content.get_by_text('Unverified', exact=True)).to_be_visible()
            await expect(page.get_by_text('Review only', exact=True)).to_be_visible()
            checks.append('unconfigured_worker_inventory_displays_unknown_availability')
            if run_worker_inventory_fixture is not None:
                async def inspect_worker_inventory() -> None:
                    async with page.expect_response(lambda value: value.url.endswith('/api/tool-registry')) as pending:
                        await check_inventory.click()
                    response = await pending.value
                    assert response.ok and response.request.method == 'GET'
                    await expect(content.get_by_text('Online', exact=True)).to_be_visible()
                    await expect(content.get_by_text('Matched', exact=True)).to_be_visible()
                    item = content.get_by_text('semgrep · Advertised by worker', exact=True)
                    await item.click()
                    await expect(content.get_by_text('1.100.0', exact=True)).to_be_visible()
                    await expect(content.get_by_text('Present', exact=True)).to_be_visible()
                    await expect(content.get_by_text('Unverified', exact=True)).to_be_visible()
                    await page.screenshot(path=output / 'vnext-worker-inventory-fixture.png')

                await run_worker_inventory_fixture(inspect_worker_inventory)
                checks.append('worker_metadata_is_visible_without_claiming_verified_execution')
            await nav.get_by_role('button', name='World model', exact=True).click()
            await expect(page.get_by_text('No saved records for this view.')).to_be_visible()
            await nav.get_by_role('button', name='Reasoning graph').click()
            await expect(page.get_by_role('heading', name='Check archived restore report')).to_be_visible()
            await page.get_by_text('Source and relationships', exact=True).first.click()
            await expect(page.get_by_text('Operator statement', exact=True).first).to_be_visible()
            await page.screenshot(path=output / 'vnext-reasoning.png')
            await nav.get_by_role('button', name='Evidence', exact=True).click()
            await expect(page.get_by_role('link', name='Inspect retained captures in Mission Control')).to_be_visible()
            await expect(page.get_by_role('heading', name='rapport-sauvegarde.md')).to_be_visible()
            checks.append('graph_empty_state_and_attached_document_evidence')

            await page.get_by_role('button', name='Pause', exact=True).click()
            await expect(page.get_by_text('Paused', exact=True)).to_be_visible()
            await page.get_by_role('button', name='Resume', exact=True).click()
            await expect(page.get_by_text('Active', exact=True)).to_be_visible()
            await page.get_by_role('button', name='Cancel mission', exact=True).click()
            await dialog.get_by_role('button', name='Confirm cancellation').click()
            await expect(page.get_by_text('Cancelled', exact=True)).to_be_visible()
            checks.append('pause_resume_and_cancel')
            await page.get_by_label('Detail level').select_option(label='Expert')
            await nav.get_by_role('button', name='Event log').click()
            for event in ('Context saved', 'Note added', 'Model configured', 'Review plan prepared', 'Mission paused',
                          'Mission resumed', 'Mission cancelled'):
                await expect(page.get_by_role('heading', name=event, exact=True).first).to_be_visible()
            await page.reload()
            await expect(page.get_by_role('heading', name='Mission cancelled', exact=True)).to_be_visible()
            await page.screenshot(path=output / 'vnext-events.png')
            checks.append('event_history_and_cancelled_state_survive_reload')

            await page.set_viewport_size({'width': 390, 'height': 844})
            await page.get_by_role('button', name='Switch to light theme').click()
            await nav.get_by_role('button', name='Conversation').click()
            assert await page.locator('html').get_attribute('data-theme') == 'light'
            await page.screenshot(path=output / 'vnext-mobile.png')
            viewport = await page.evaluate('''() => {
                const root = document.documentElement;
                return {viewport: root.clientWidth, document: root.scrollWidth};
            }''')
            assert viewport['document'] <= viewport['viewport'], viewport
            checks.append('light_theme_mobile_layout')

            if retained_sid is not None:
                await page.set_viewport_size({'width': 1440, 'height': 960})
                await page.goto(f'{base}/mission-workspace?sid={retained_sid}&view=asset')
                archive = page.get_by_role('article').filter(has=page.get_by_role('heading', name='Saved archive'))
                await expect(archive).to_be_visible()
                await archive.get_by_text('Source and relationships', exact=True).click()
                await expect(archive.get_by_text('Contains · Restore report', exact=True)).to_be_visible()
                await nav.get_by_role('button', name='Evidence', exact=True).click()
                await expect(page.get_by_role('heading', name='Retained HAR capture', exact=True)).to_be_visible()
                await page.get_by_text('Source and relationships', exact=True).first.click()
                await expect(page.get_by_text('Source integrity', exact=True)).to_be_visible()
                await expect(page.get_by_text('Verified', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'vnext-retained-evidence.png')
                await page.set_viewport_size({'width': 390, 'height': 844})
                assert await page.evaluate('document.documentElement.scrollWidth <= document.documentElement.clientWidth')
                await page.set_viewport_size({'width': 1440, 'height': 960})
                checks.append('saved_asset_relationship_and_evidence_source_inspected')
                if queued_checks:
                    await nav.get_by_role('button', name='Review decisions').click()
                    reflection = page.get_by_role('article').filter(has=page.get_by_role('heading', name='Plan revision'))
                    await expect(reflection.get_by_text('Rebuilt after checking source integrity.')).to_be_visible()
                    await expect(reflection.get_by_text('Contradicted → Verified', exact=False)).to_be_visible()
                    await page.screenshot(path=output / 'vnext-integrity-rebuild.png')
                    checks.append('saved_integrity_revision_and_source_state_change_visible')
                    related = page.get_by_role('article', name='Vérifier l’intégrité de la capture archivée')
                    await related.get_by_text('Related hypotheses', exact=True).click()
                    await expect(related.get_by_text('The report may be a historical copy', exact=True)).to_be_visible()
                    await expect(related.get_by_text('Unconfirmed · Revision 1', exact=True)).to_be_visible()
                    await expect(related.get_by_text('Rejected archive interpretation', exact=True)).to_have_count(0)
                    await page.screenshot(path=output / 'vnext-planning-hypotheses.png')
                    checks.append('review_task_shows_current_unconfirmed_hypothesis_with_evidence')

            async def complete_review(closure_sid: str) -> None:
                await page.goto(f'{base}/mission-workspace?sid={closure_sid}&view=objectives')
                await page.get_by_role('button', name='Complete mission', exact=True).click()
                await dialog.get_by_role('button', name='Confirm completion').click()
                await expect(page.get_by_role('heading', name='Verified completion')).to_be_visible()
                await page.reload()
                await expect(page.get_by_text('Completed', exact=True)).to_be_visible()
                await expect(page.get_by_role('button', name='Revise objective')).to_have_count(0)
                await page.screenshot(path=output / 'vnext-verified-completion.png')
                checks.append('verified_completion_survives_refresh_and_freezes_edits')

            async def reopen_review(closure_sid: str) -> None:
                await page.goto(f'{base}/mission-workspace?sid={closure_sid}&view=objectives')
                await expect(page.get_by_text('Completion needs review', exact=True)).to_be_visible()
                await page.get_by_role('button', name='Reopen for review').click()
                await expect(page.get_by_text('Draft', exact=True)).to_be_visible()
                await expect(page.get_by_text('Contradicted', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'vnext-reopened-completion.png')
                checks.append('changed_evidence_reopens_completed_review')

            if run_completion_fixture is not None:
                await run_completion_fixture(complete_review, reopen_review)

            if rebuilt_plan_sid is not None:
                await page.goto(f'{base}/mission-workspace?sid={rebuilt_plan_sid}&view=reviews')
                await expect(page.get_by_text('Rebuilt from the saved evidence.', exact=True)).to_be_visible()
                await expect(page.get_by_role('heading', name='Open evidence conflicts')).to_be_visible()
                review = page.get_by_role('article', name='Compare archive observations')
                await expect(review.get_by_text('Awaiting review', exact=True)).to_be_visible()
                await expect(review.get_by_text('Approved', exact=True)).to_have_count(0)
                await page.reload()
                await expect(review.get_by_role('button', name='Approve review', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'vnext-rebuilt-review-plan.png')
                checks.append('automatic_conflict_revision_visible_and_awaits_fresh_review_after_reload')
                if run_research_fixture is not None:
                    await nav.get_by_role('button', name='Event log').click()
                    await expect(page.get_by_role('heading', name='Evidence conflict reopened review')).to_be_visible()

                    async def inspect_live_research(event_id: str) -> None:
                        event = page.get_by_role('article').filter(has=page.get_by_text(event_id, exact=True))
                        await expect(event.get_by_role('heading', name='Linked research changed')).to_be_visible(timeout=15000)
                        await expect(event).to_have_count(1)
                        await page.screenshot(path=output / 'vnext-live-research-event.png')

                    await run_research_fixture(inspect_live_research)
                    await nav.get_by_role('button', name='Review decisions').click()
                    await expect(page.get_by_text('Rebuilt after the linked hypotheses changed.')).to_be_visible()
                    await review.get_by_text('Related hypotheses').click()
                    await expect(review.get_by_text('Unconfirmed · Revision 3', exact=True)).to_be_visible()
                    existing_review = await review.element_handle()
                    await save_from_another_client('Read the replacement plan.', mission_id=rebuilt_plan_sid)
                    await page.wait_for_function('(node) => !node.isConnected', arg=existing_review, timeout=15000)
                    await expect(review.get_by_text('Unconfirmed · Revision 3', exact=True)).to_be_visible()
                    await expect(review.get_by_role('button', name='Approve review', exact=True)).to_be_visible()
                    checks.append('live_research_event_replaced_plan_and_preserved_open_review_details')

            async def inspect_model(model_sid: str) -> None:
                await page.get_by_role('button', name='New mission', exact=True).click()
                await page.get_by_label('Detail level').select_option(label='Assisted')
                await page.get_by_role('button', name='Create a blank mission').click()
                await dialog.get_by_label('Mission name').fill('Catalog selection fixture')
                await dialog.get_by_role('button', name='Create mission', exact=True).click()
                await expect(page.get_by_role('heading', name='Catalog selection fixture', exact=True)).to_be_visible()
                await nav.get_by_role('button', name='Mission settings').click()
                await page.get_by_role('button', name='Configure mission').click()
                await dialog.get_by_role('button', name='Browse OpenRouter models').click()
                await dialog.get_by_label('OpenRouter catalog').select_option('fixture/context-reader')
                await expect(dialog.get_by_text(re.compile(r'\$0\.08\d* input / \$0\.09\d* output'))).to_be_visible()
                await expect(dialog.get_by_text(re.compile(r'32[,.]?000 context tokens'))).to_be_visible()
                await dialog.get_by_role('button', name='Save configuration').click()
                await expect(page.get_by_text('fixture/context-reader', exact=True)).to_be_visible()
                checks.append('available_model_selected_with_catalog_prices_and_context_window')

                await page.goto(f'{base}/mission-workspace?sid={model_sid}')
                await page.reload()
                for role in ('Planner', 'Investigator', 'Reviewer'):
                    await expect(page.get_by_role('article', name=f'{role} analysis')).to_be_visible()
                await page.screenshot(path=output / 'vnext-current-role-analyses.png', full_page=True)
                await page.get_by_role('article', name='Planner analysis').get_by_role('button', name='Review suggested context').click()
                intent = 'Review the saved restoration logs'
                criterion = 'Confirm that a restore completed'
                await expect(dialog.get_by_role('heading', name='Analyzed mission description')).to_be_visible()
                await expect(dialog.locator('mark')).to_have_text('a restore succeeded')
                await expect(dialog.get_by_text(re.compile(r'Historical note does not establish that a restore succeeded'))).to_be_visible()
                await expect(dialog.get_by_label('a restore succeeded', exact=True)).not_to_be_checked()
                await page.screenshot(path=output / 'vnext-description-source-review.png')
                await dialog.get_by_role('button', name='Edit suggested context').click()
                await expect(dialog.get_by_label('Intended use')).to_have_value(intent)
                await expect(dialog.get_by_label('Success criteria')).to_have_value(criterion)
                await expect(dialog.get_by_label('Declared facts')).to_have_value('')
                await dialog.get_by_role('button', name='Save context').click()
                await expect(page.get_by_role('heading', name='Success criteria', exact=True)).to_be_visible()
                await expect(page.get_by_role('button', name='Review suggested context')).to_have_count(0)
                checks.append('roles_survive_reload_and_revised_context_retires_suggestions')
                checks.append('retained_description_shows_negation_and_requires_fact_selection')
                await nav.get_by_role('button', name='Objectives', exact=True).click()
                await page.get_by_role('button', name='Draft from mission criteria').click()
                await expect(dialog.get_by_label('Objective title')).to_have_value(intent)
                await expect(dialog.get_by_label('Acceptance criterion')).to_have_value(criterion)
                await dialog.get_by_role('button', name='Save objective').click()
                await expect(page.get_by_role('heading', name=intent, exact=True)).to_be_visible()
                await nav.get_by_role('button', name='Review decisions', exact=True).click()
                await page.get_by_role('button', name='Prepare review plan').click()
                await expect(page.get_by_role('article', name=intent, exact=True)
                             .get_by_text('Evidence status · Unconfirmed', exact=True)).to_be_visible()
                await page.screenshot(path=output / 'vnext-context-to-plan.png')
                checks.append('operator_adopts_model_context_then_drafts_unconfirmed_review_plan')

            # The earlier unavailable-catalog check needs an account with no key.
            async def analyze_passage(model_sid: str) -> dict:
                await page.goto(f'{base}/mission-workspace?sid={model_sid}')
                await page.get_by_role('button', name='private-record.txt · Redacted line 1, column 1').click()
                await dialog.get_by_role('button', name='Request passage analysis').click()
                await expect(dialog.get_by_text('Le journal de restauration confirme un contrôle mardi.', exact=True)).to_be_visible()
                await expect(dialog.get_by_text('This second line remains local.', exact=True)).to_have_count(0)
                await dialog.get_by_label('Cognitive role').select_option('investigator')
                consent = dialog.get_by_label('Share this passage with OpenRouter')
                await expect(consent).not_to_be_checked()
                await consent.check()
                route = f'/api/mission/{model_sid}/cognition/analysis'
                async with page.expect_response(lambda value: value.url.endswith(route) and value.request.method == 'POST') as pending:
                    await dialog.get_by_role('button', name='Send passage for analysis').click()
                response = await pending.value
                assert response.ok, await response.text()
                await expect(page.get_by_role('heading', name='Investigator passage analysis')).to_be_visible()
                await page.reload()
                await page.get_by_role('button', name='Inspect passage analysis').click()
                await expect(dialog.locator('mark')).to_have_text('un contrôle mardi')
                await expect(dialog.get_by_text('This second line remains local.', exact=True)).to_be_visible()
                await expect(dialog.get_by_role('button', name='Edit suggested context')).to_have_count(0)
                await page.screenshot(path=output / 'vnext-consented-passage-analysis.png')
                await dialog.get_by_role('button', name='Close dialog').click()
                checks.append('owner_approves_one_passage_and_reopens_grounded_result')
                return response.request.post_data_json

            async def approve_model_budget(model_sid: str, calls: int, tokens: int) -> None:
                await page.goto(f'{base}/mission-workspace?sid={model_sid}&view=settings')
                verify = page.get_by_role('button', name='Verify OpenRouter pricing')
                review = page.get_by_role('button', name='Review spending approval')
                await expect(verify).to_be_enabled()
                await expect(review).to_have_count(0)
                async with page.expect_response(lambda value: value.url.endswith('/model-tariff/refresh')) as checked:
                    await verify.click()
                quote = await checked.value
                assert quote.ok and quote.request.method == 'POST'
                await expect(page.get_by_text('Pricing verified. Spending approval required.', exact=True)).to_be_visible()
                await review.click()
                await dialog.get_by_label('Maximum model requests').fill(str(calls))
                await dialog.get_by_label('Maximum model tokens').fill(str(tokens))
                await expect(dialog.get_by_label('Maximum approved spending in USD')).to_have_value('0.05')
                async with page.expect_response(lambda value: value.url.endswith('/model-budget')
                                                and value.request.method == 'PUT') as pending:
                    await dialog.get_by_role('button', name='Approve analysis budget').click()
                approved = await pending.value
                assert approved.ok, await approved.text()
                body = approved.request.post_data_json
                assert body['expected_revision'] and body['max_calls'] == calls and body['max_tokens'] == tokens
                assert body['max_cost_microusd'] == 50_000
                await expect(page.get_by_text('Analysis budget approved.', exact=True)).to_be_visible()
                await page.reload()
                await expect(page.get_by_text('Pricing approved.', exact=True)).to_be_visible()
                await expect(page.get_by_role('button', name='Review spending limits')).to_be_visible()
                await page.screenshot(path=output / 'vnext-model-budget.png')
                checks.append('mission_workspace_verified_price_and_approved_revision_bound_spending')

            if run_model_fixture is not None:
                await run_model_fixture(inspect_model, analyze_passage, approve_model_budget)

            await page.goto(base + '/')
            await page.locator('#settings-button').click()
            keys = page.locator('#llm-keys-list')
            await expect(keys.get_by_text('groq: Retired fixture key · retired provider', exact=True)).to_be_visible()
            await page.get_by_text('Add OpenRouter key', exact=True).click()
            await page.get_by_label('OpenRouter API key').fill('disposable-browser-key')
            await page.locator('#new-key-label').fill('Disposable browser credential')
            async with page.expect_response(lambda value: value.url.endswith('/api/keys/')
                                            and value.request.method == 'POST') as pending:
                await page.locator('#new-key-add').click()
            saved_key = await pending.value
            assert saved_key.ok and saved_key.request.post_data_json['provider'] == 'openrouter'
            row = keys.locator('.form-row').filter(has_text='Disposable browser credential')
            await expect(row).to_be_visible()
            await expect(page.get_by_label('OpenRouter API key')).to_have_value('')
            await page.locator('.settings-section').filter(has_text='Model credentials').screenshot(
                path=output / 'vnext-openrouter-settings.png')
            page.once('dialog', lambda confirmation: confirmation.accept())
            await row.get_by_role('button', name='Delete').click()
            await expect(row).to_have_count(0)
            checks.append('legacy_settings_manage_openrouter_keys_and_display_retired_credentials')
            assert not errors, errors
            chromium = [p for p in psutil.Process().children(recursive=True)
                        if 'chrome' in p.name().lower()]
            rss = 0
            for process in chromium:
                try:
                    rss += process.memory_info().rss
                except psutil.NoSuchProcess:
                    continue
            return {'browser': browser.version, 'headless': False, 'chromium_sandbox': True,
                    'checks': checks, 'page_errors': errors, 'browser_process_rss_bytes': rss,
                    'elapsed_ms': round((perf_counter() - started) * 1000, 2)}
        finally:
            await browser.close()
