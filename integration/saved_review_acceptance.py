"""Run one saved-evidence specialist pilot against an existing ARIA approval.

The default mode reads the budget, owner scope and approved tariff. With --execute,
the real saved-review coordinator may send one C12 analysis. A challenge needs a
separate approval. Budget settings, quotes and policies are preserved.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
import uuid
from unittest.mock import patch

import httpx
from fastapi import HTTPException

from evaluation.blinded_evidence import deterministic_baseline, export_packet, load_corpus, source_checks
from evaluation.competence import digest

MODEL = 'deepseek/deepseek-v4-flash'
ENDPOINT = 'baidu/fp8'
CORPUS = Path('evaluation/fixtures/competence/blinded-evidence-v2.json')
CORPUS_SHA256 = '0c0f1588d0683307c72d218a7841f1bea875ada3d6793e8336de0902c4e341f1'
PACKET_SHA256 = '87222102d47d8ccc6d71108a2f9d484633fa939ee86a279723b5903b626f3c15'
CASE_ID = 'C12'
APPROVED_CAP = 50_000
MISSION_CAP = 2_000_000
MAX_CALLS = 1
MAX_TASK_TOKENS = 11_600
MAX_COST_MICROUSD = 338
OUTPUT_LIMIT = 1536
SOURCE = 'sanitized_recorded_lab_projection'
CONCLUSION = 'Assess the following claim using only the supplied observations. Return one conclusion with a disposition, cite all supplied observations, and state any missing control. Claim: '


class PilotStop(RuntimeError):
    """A fixed, reportable reason for ending the pilot."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise PilotStop(reason)


def within_pilot_reservation(tokens: int, cost_microusd: int) -> bool:
    return 0 < tokens <= MAX_TASK_TOKENS and 0 <= cost_microusd <= MAX_COST_MICROUSD


def frozen_inputs() -> tuple[dict, dict, dict]:
    corpus = load_corpus(CORPUS, CORPUS_SHA256)
    packet = export_packet(corpus)
    sources = source_checks(corpus)
    require(packet['packet_sha256'] == PACKET_SHA256 and len(packet['cases']) == 17, 'packet_changed')
    require(all(status == 'matched' for status in sources.values()), 'source_digest_mismatch')
    case_ids = [case['id'] for case in corpus['cases']]
    require(len(case_ids) == len(set(case_ids)) and CASE_ID in case_ids, 'invalid_case_ids')
    for case in corpus['cases']:
        refs = [row['id'] for row in case['observations']]
        reference = case['reference']
        require(bool(refs) and len(refs) == len(set(refs))
                and all(row['source'] in sources and row['location'] for row in case['observations'])
                and bool(reference['reason']) and set(reference['citations']) <= set(refs)
                and all(len(set(pair)) == 2 and set(pair) <= set(refs) for pair in reference['conflicts']),
                'invalid_evidence_provenance')
    return corpus, packet, sources


def pilot_case(corpus: dict, packet: dict) -> tuple[dict, dict, dict]:
    case = next(row for row in packet['cases'] if row['id'] == CASE_ID)
    frozen = next(row for row in corpus['cases'] if row['id'] == CASE_ID)
    provenance = {row['id']: {'artifact_sha256': corpus['sources'][row['source']]['sha256'],
                             'location': row['location']} for row in frozen['observations']}
    return case, provenance, frozen['reference']


def score_specialist(reference: dict, conclusion: dict, evidence_ids: dict[str, str]) -> dict:
    """Score a structurally valid conclusion against the operator-only key."""
    cited = conclusion.get('evidence_references', [])
    disposition = conclusion.get('disposition')
    require(conclusion.get('verified') is False and disposition in ('supported', 'rejected', 'inconclusive')
            and len(cited) == len(evidence_ids) and set(cited) == set(evidence_ids.values()),
            'saved_review_result_invalid_or_incomplete')
    reverse_ids = {entry: alias for alias, entry in evidence_ids.items()}
    aliases = [reverse_ids[entry] for entry in cited]
    return {'expected_disposition': reference['disposition'], 'specialist_disposition': disposition,
            'disposition_match': reference['disposition'] == disposition, 'citation_aliases': aliases,
            'required_citations_present': set(reference['citations']) <= set(aliases),
            'semantic_rationale_review': 'requires independent human review'}


def receipt_accounting(attempt: dict, output_limit: int) -> dict:
    """Match the OpenRouter usage receipt to the settled application reservation."""
    receipt = attempt.get('provider_usage') or {}
    counts = [receipt.get(key) for key in ('prompt_tokens', 'completion_tokens', 'total_tokens')]
    require(attempt.get('provider') == 'openrouter' and attempt.get('model') == receipt.get('model') == MODEL
            and bool(receipt.get('id')) and bool(receipt.get('provider'))
            and all(type(value) is int and value >= 0 for value in counts), 'provider_receipt_incomplete')
    incoming, outgoing, total = counts
    try:
        cost = Decimal(receipt['cost'])
    except (KeyError, TypeError, InvalidOperation, ValueError):
        raise PilotStop('provider_cost_unavailable') from None
    require(cost.is_finite() and cost >= 0, 'provider_cost_invalid')
    require(incoming + outgoing == total == attempt.get('reported_tokens')
            and total <= attempt['reserved_tokens'] and outgoing <= output_limit,
            'provider_tokens_do_not_reconcile')
    cost_micro = int((cost * 1_000_000).to_integral_value(rounding=ROUND_CEILING))
    require(cost_micro == attempt.get('reported_cost_microusd') <= attempt['reserved_cost_microusd'],
            'provider_cost_does_not_reconcile')
    return {'provider_request_id': receipt['id'], 'provider_reported_model': receipt['model'],
            'upstream_provider': receipt['provider'], 'input_tokens': incoming, 'output_tokens': outgoing,
            'total_tokens': total, 'reported_cost_usd': str(cost),
            'reported_cost_microusd': cost_micro, 'finish_reason': receipt.get('finish_reason')}


async def authenticate(sid: str):
    from api.auth import authenticate_socket_token

    fields = dict(line.split(': ', 1) for line in (Path.home() / 'aria-secrets' / 'login.txt').read_text().splitlines() if ': ' in line)
    require(fields.get('Username') == 'labadmin' and bool(fields.get('Password')), 'labadmin_credentials_unavailable')
    async with httpx.AsyncClient(base_url='http://127.0.0.1:7000', timeout=10, trust_env=False,
                                 follow_redirects=False) as client:
        login = await client.post('/api/login', json={'username': fields['Username'], 'password': fields['Password']})
        require(login.status_code == 200, f'aria_login_http_{login.status_code}')
        body = login.json()
        identity = await authenticate_socket_token(body['token'])
        require(identity.username == 'labadmin' and identity.role == 'admin', 'unexpected_aria_identity')
        budget = await client.get(f'/api/team/{sid}/model-budget')
        require(budget.status_code == 200, f'aria_engagement_budget_http_{budget.status_code}')
    return identity, budget.json()


async def authenticated_price(owner: str, approved: dict) -> tuple[dict, str]:
    """Verify the pinned endpoint through the sole existing active OpenRouter key."""
    from llm.pool_manager import pool_manager
    from llm.provider_tariffs import select_quote

    await pool_manager.refresh_user_keys(owner)
    pool = pool_manager.get_pool(owner)
    saved_keys = [item for item in pool.keys if item.provider == 'openrouter'] if pool else []
    require(len(saved_keys) == 1, 'exact_openrouter_key_unavailable_or_ambiguous')
    key = pool_manager._find_best_key(pool) if pool else None
    require(key is not None and key.key_id == saved_keys[0].key_id, 'openrouter_key_unavailable')
    token = pool_manager.decrypt_key(key.encrypted_key)
    async with httpx.AsyncClient(base_url='https://openrouter.ai/api/v1/', timeout=15, trust_env=False,
                                 follow_redirects=False, headers={'Authorization': 'Bearer ' + token}) as client:
        results = []
        for path in ('key', 'models/user', f'models/{MODEL}/endpoints'):
            try:
                result = await client.get(path)
            except httpx.RequestError as exc:
                raise PilotStop(f'provider_metadata_{type(exc).__name__}') from None
            require(result.status_code == 200, f'provider_metadata_http_{result.status_code}')
            results.append(result.json()['data'])
    key_info, catalog, endpoint_set = results
    endpoint_set = {**endpoint_set, 'endpoints': [
        entry for entry in endpoint_set['endpoints'] if entry.get('tag') == approved['endpoint']]}
    fresh = select_quote(MODEL, catalog, endpoint_set)
    fields = ('model', 'endpoint', 'input_usd_per_million', 'output_usd_per_million', 'microusd_per_million')
    require(all(fresh[field] == approved[field] for field in fields), 'live_price_differs_from_approved_quote')
    remaining = key_info.get('limit_remaining')
    require(remaining is None or type(remaining) in (int, float), 'invalid_provider_key_limit')
    return ({**{field: fresh[field] for field in fields}, 'structured_outputs': fresh['structured_outputs'],
             'checked_at': fresh['retrieved_at'], 'per_key_limit_remaining_usd': remaining}, key.key_id)


async def catalog_projections(sid: str, owner: str, case: dict, provenance: dict) -> dict[str, str]:
    """Save immutable derived notes, with the original artifacts bound locally by digest."""
    from memory.database_models import ChatLog, async_session
    from memory.program_policy import owned_engagement
    from memory.team_tasks import EvidenceInput, team_store

    items = {}
    async with async_session() as db:
        await owned_engagement(db, sid, owner)
        for row in case['observations']:
            namespace = f'aria-v2-passive:{sid}:{PACKET_SHA256}:{case["id"]}:{row["id"]}'
            chat_id = str(uuid.uuid5(uuid.NAMESPACE_URL, namespace))
            metadata = {'source': SOURCE, 'packet_sha256': PACKET_SHA256,
                        'case_id': case['id'], 'observation_id': row['id'],
                        'artifact_sha256': provenance[row['id']]['artifact_sha256'],
                        'artifact_location': provenance[row['id']]['location']}
            stored = await db.get(ChatLog, chat_id)
            if stored is None:
                db.add(ChatLog(id=chat_id, session_id=sid, role='tool_output', msg_type='text',
                               content=row['text'], data=metadata))
            else:
                require(stored.session_id == sid and stored.role == 'tool_output'
                        and stored.content == row['text'] and stored.data == metadata, 'frozen_projection_changed')
            items[row['id']] = chat_id
        await db.commit()

    evidence = {}
    for label, chat_id in items.items():
        recorded = await team_store.catalog(sid, owner, EvidenceInput(
            request_id=uuid.uuid5(uuid.NAMESPACE_URL, f'aria-v2-passive-catalog:{chat_id}'),
            source_kind='chat', source_id=chat_id))
        expected = next(row['text'] for row in case['observations'] if row['id'] == label)
        require(recorded['data']['summary'] == expected
                and recorded['data']['provenance'] == SOURCE, 'catalog_projection_mismatch')
        evidence[label] = recorded['entity_id']
    return evidence


def usage_view(status: dict) -> dict:
    return {key: status['usage'].get(key, 0) for key in (
        'calls', 'reserved_tokens', 'reserved_cost_microusd', 'reported_tokens', 'reported_cost_microusd',
        'unknown_usage_calls', 'unknown_cost_calls', 'stopped', 'stop_reason')}


async def run(sid: str, output: Path, execute: bool) -> dict:
    from config.settings import settings
    from llm.base_llm import response_output_limit
    from llm.engagement_budget import engagement_context, model_accounting, reservation_ceiling, task_context
    from llm.pool_manager import openrouter_only, pool_manager
    from llm.provider_tariffs import checked_quote
    from llm.request_metrics import RequestMetrics
    from llm.saved_review_privacy import OPENROUTER_URL, REVIEW_QUESTIONS, saved_review, validate_review_json
    from memory.engagement_profiles import stored_profile
    from memory.team_tasks import CreateTask, TaskSpec, team_store
    from orchestrator.team_coordinator import team_coordinator

    corpus, packet, sources = frozen_inputs()
    case, provenance, reference = pilot_case(corpus, packet)
    output.mkdir(mode=0o700, parents=True)
    report = {
        'mode': 'execute' if execute else 'preflight', 'engagement': sid,
        'corpus_sha256': CORPUS_SHA256, 'packet_sha256': PACKET_SHA256, 'source_integrity': sources,
        'selected_cases': [CASE_ID], 'expected_provider_route': ENDPOINT,
        'max_physical_calls': MAX_CALLS, 'max_task_tokens': MAX_TASK_TOKENS,
        'max_cost_microusd': MAX_COST_MICROUSD,
        'requested_output_limit': OUTPUT_LIMIT, 'mission_ceiling_microusd': MISSION_CAP,
        'effective_output_limit': min(settings.OPENROUTER_MAX_OUTPUT_TOKENS, OUTPUT_LIMIT),
        'admissions': [], 'attempts': [], 'physical_requests': [],
        'cases': {CASE_ID: {'provenance': provenance, 'deterministic': deterministic_baseline({
            'packet_sha256': PACKET_SHA256, 'cases': [case]})['cases'][0]}}, 'stop': None,
    }
    path = output / 'result.json'

    def checkpoint() -> None:
        tmp = output / 'result.tmp'
        tmp.write_text(json.dumps(report, indent=2) + '\n')
        tmp.replace(path)

    def observe_guard(func):
        async def checked(*args, **kwargs):
            try:
                return await func(*args, **kwargs)
            except PilotStop as exc:
                report['guard_rejection'] = str(exc)
                checkpoint()
                raise
        return checked

    checkpoint()
    owner = None
    key_id = None
    phase = openrouter_only.set(True)
    output_cap = response_output_limit.set(OUTPUT_LIMIT)
    expected: dict = {}
    initial: dict = {}
    start = perf_counter()
    real_reserve = model_accounting.reserve
    real_reserve_key = pool_manager._reserve_key
    real_post = RequestMetrics.post

    async def guarded_reserve(actor, provider, model, prompt, system, *, check_only=False, provider_key_id=None):
        require(actor == owner and engagement_context.get() == {'session_id': sid, 'owner': owner}
                and saved_review.get() and provider == 'openrouter' and model == MODEL, 'unexpected_request_scope')
        task = task_context.get() or {}
        require(task.get('id') == expected['task_id'] and task.get('run_id') == expected['run_id'],
                'unexpected_task_dispatch_or_duplicate')
        body = validate_review_json(prompt, wrapped=True)
        offered = {item['id']: item for item in body['saved_observations']}
        require(body['objective'] == expected['objective'] and offered == expected['evidence']
                and body['question'] == expected['question']
                and body['unverified_prior_claims'] == expected['prior_claims'], 'frozen_prompt_or_handoff_mismatch')

        quote = report['approved_quote']
        tokens, cost = reservation_ceiling(prompt, system + '{}', quote['microusd_per_million'])
        snapshot = await model_accounting.status(sid, owner)
        current = snapshot['admission']['remaining']
        require(snapshot['limits'] == initial['limits'] and snapshot['approved_at'] == initial['approved_at']
                and not snapshot['usage'].get('stopped'), 'approved_budget_changed_or_stopped')
        require(len(report['physical_requests']) < MAX_CALLS and current['calls'] >= 1
                and within_pilot_reservation(tokens, cost) and tokens <= current['tokens']
                and cost <= current['cost_microusd']
                and snapshot['usage'].get('reserved_cost_microusd', 0) + cost <= MISSION_CAP,
                'pilot_reservation_exceeds_headroom')
        prompt_hash, system_hash = sha256(prompt.encode()).hexdigest(), sha256(system.encode()).hexdigest()
        binding = {'task_id': task['id'], 'run_id': task['run_id'], 'case_id': expected['case_id'],
                   'stage': expected['stage'], 'prompt_sha256': prompt_hash, 'system_sha256': system_hash,
                   'reserved_tokens': tokens, 'reserved_cost_microusd': cost,
                   'max_output_tokens': min(settings.OPENROUTER_MAX_OUTPUT_TOKENS, OUTPUT_LIMIT)}
        if not check_only:
            require(expected.get('admission') == binding and not expected.get('reservation'), 'exact_admission_required')
            require(key_id is not None and provider_key_id == key_id, 'openrouter_key_changed_after_preflight')
        try:
            answer = await real_reserve(actor, provider, model, prompt, system, check_only=check_only,
                                        provider_key_id=provider_key_id)
        except HTTPException as exc:
            code = exc.detail.get('code') if isinstance(exc.detail, dict) else None
            report['admissions'].append({**binding, 'ready': False, 'http_status': exc.status_code, 'code': code})
            checkpoint()
            raise
        if check_only:
            require(answer.get('ready') is True, 'exact_admission_unconfirmed')
            expected['admission'] = binding
            report['admissions'].append({**binding, 'ready': True, 'headroom_before_call': current,
                'input_and_framing_bound_tokens': tokens - binding['max_output_tokens']})
        else:
            require(answer['reserved_tokens'] == tokens and answer['reserved_cost_microusd'] == cost,
                    'durable_reservation_mismatch')
            expected['reservation'] = answer['id']
        checkpoint()
        return answer

    async def guarded_post(metrics, client, url, **kwargs):
        require(url == OPENROUTER_URL and 'json' not in kwargs and expected.get('reservation')
                and not expected.get('sent'), 'unexpected_provider_transport_or_retry')
        raw = kwargs.get('content')
        require(isinstance(raw, bytes), 'saved_review_wire_payload_missing')
        wire = json.loads(raw)
        admission = expected['admission']
        quote = report['approved_quote']
        require(wire['model'] == MODEL and wire['max_tokens'] == admission['max_output_tokens']
                and wire['provider'] == {'allow_fallbacks': False, 'require_parameters': True,
                    'only': [quote['endpoint']], 'max_price': {'prompt': float(quote['input_usd_per_million']),
                    'completion': float(quote['output_usd_per_million'])}}
                and [sha256(row['content'].encode()).hexdigest() for row in wire['messages']] ==
                    [admission['system_sha256'], admission['prompt_sha256']], 'wire_payload_changed_after_admission')
        physical = {'case_id': expected['case_id'], 'stage': expected['stage'], 'task_id': expected['task_id'],
                    'attempt_id': expected['reservation'], 'wire_sha256': sha256(raw).hexdigest(),
                    'http_status': None}
        expected['sent'] = True
        report['physical_requests'].append(physical)
        checkpoint()
        response = await real_post(metrics, client, url, **kwargs)
        physical['http_status'] = response.status_code
        checkpoint()
        return response

    async def guarded_key_reserve(actor: str, selected_id: str) -> bool:
        require(actor == owner and key_id is not None and selected_id == key_id
                and expected.get('admission') and not expected.get('reservation'),
                'openrouter_key_changed_after_preflight')
        return await real_reserve_key(actor, selected_id)

    async def stage(task: dict, offered: dict) -> dict:
        run_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f'aria-internal-run:{task["id"]}:{task["attempts"] + 1}'))
        expected.clear()
        expected.update(case_id=CASE_ID, stage='specialist', task_id=task['id'], run_id=run_id,
                        objective=task['objective'], evidence=offered, question=REVIEW_QUESTIONS[False], prior_claims=[])
        require(task['state'] == 'queued' and task['attempts'] == 0, 'task_already_attempted')
        begun = perf_counter()
        result = await team_coordinator.run(sid, owner, task['id'], run_id, 'intermediate', internal_batch=True)
        snapshot = await model_accounting.status(sid, owner)
        record = {'task_id': task['id'], 'run_id': run_id, 'elapsed_ms': round((perf_counter() - begun) * 1000, 3),
                  'state': result['data']['state'], 'result': result['data'].get('result')}
        report['cases'][CASE_ID]['specialist'] = record
        attempts = [row for row in snapshot['attempts'] if row.get('task_id') == task['id']
                    and row.get('task_run_id') == run_id]
        if attempts:
            require(len(attempts) == 1 and attempts[0]['id'] == expected.get('reservation'), 'attempt_identity_mismatch')
            attempt = attempts[0]
            fields = ('id', 'task_id', 'task_run_id', 'logical_request_id', 'state', 'error_code', 'timings',
                      'reserved_tokens', 'reserved_cost_microusd', 'reported_tokens', 'reported_cost_microusd',
                      'provider_usage', 'provider_error')
            entry = {key: attempt.get(key) for key in fields}
            report['attempts'].append({**entry, 'case_id': CASE_ID, 'stage': 'specialist'})
            checkpoint()
            require(expected.get('sent'), 'reserved_without_confirmed_dispatch')
            physical, = report['physical_requests']
            require(physical['http_status'] != 429, 'rate_limited')
            require(attempt['state'] == 'succeeded', attempt.get('error_code') or 'provider_attempt_failed')
            require(physical['http_status'] == 200, 'provider_response_unconfirmed')
            try:
                record['receipt'] = receipt_accounting(attempt, expected['admission']['max_output_tokens'])
            except PilotStop as exc:
                record['receipt_issue'] = str(exc)
        checkpoint()
        rejections = (record['result'] or {}).get('rejections') or []
        require(bool(attempts), report.get('guard_rejection') or
                (rejections[0]['code'] if rejections else 'no_provider_dispatch'))
        hypotheses = (record['result'] or {}).get('hypotheses', [])
        require(record['state'] == 'analyzed' and len(hypotheses) == 1, 'saved_review_result_invalid_or_incomplete')
        return record

    try:
        require(settings.LLM_ROUTING == 'cloud' and settings.OPENROUTER_MODEL == MODEL, 'unexpected_application_model')
        identity, live = await authenticate(sid)
        owner = identity.user_id
        initial = await model_accounting.status(sid, owner)
        ledger = await team_store.view(sid, owner)
        profile = stored_profile(ledger['scope']) or {}
        require(initial['limits'] == live['limits'] and initial['approved_at'] == live['approved_at']
                and initial['admission'] == live['admission'], 'running_api_and_sql_budget_mismatch')
        report['before'] = {'selection': initial['configured_selection'], 'approved_at': initial['approved_at'],
                            'limits': initial['limits'], 'admission': initial['admission'], 'usage': usage_view(initial),
                            'profile_kind': profile.get('kind'), 'profile_model_sharing': profile.get('model_sharing'),
                            'application_provider_sharing': initial['application_data_policy'].get('provider_sharing')}
        require(initial['approved_at'] and initial['limits']['max_cost_microusd'] == APPROVED_CAP
                and initial['configured_selection'] == {'provider': 'openrouter', 'model': MODEL}, 'approved_budget_or_model_mismatch')
        require(profile.get('kind') == 'private_lab' and profile.get('model_sharing') == 'redacted_metadata'
                and initial['application_data_policy'].get('provider_sharing') == 'redacted_metadata',
                'saved_engagement_provider_sharing_not_allowed')
        from llm.engagement_budget import ModelLimits
        tariff, = [row for row in ModelLimits.model_validate(initial['limits']).tariffs
                    if row.provider == 'openrouter' and row.model == MODEL]
        quote = checked_quote({'model_tariffs': initial['tariff_quotes']}, tariff)
        require(quote['endpoint'] == ENDPOINT, 'approved_provider_route_changed')
        report['approved_quote'] = {key: quote[key] for key in (
            'id', 'model', 'endpoint', 'input_usd_per_million', 'output_usd_per_million',
            'microusd_per_million', 'expires_at')}
        max_cost = (MAX_TASK_TOKENS * tariff.microusd_per_million + 999999) // 1000000
        maximum = {'calls': MAX_CALLS, 'tokens': MAX_CALLS * MAX_TASK_TOKENS, 'cost_microusd': MAX_CALLS * max_cost}
        report['pilot_reservation_upper_bound'] = maximum
        require(not initial['admission']['reasons'] and not initial['admission']['configured_provider_prerequisites'],
                'configured_admission_blocked')
        require(within_pilot_reservation(maximum['tokens'], maximum['cost_microusd']),
                'pilot_reservation_exceeds_fixed_ceiling')
        require(all(maximum[field] <= initial['admission']['remaining'][field] for field in maximum)
                and initial['usage'].get('reserved_cost_microusd', 0) + maximum['cost_microusd'] <= MISSION_CAP,
                'whole_pilot_reservation_ceiling_exceeds_headroom')
        checkpoint()
        report['provider_metadata'], key_id = await authenticated_price(owner, quote)
        remaining_usd = report['provider_metadata']['per_key_limit_remaining_usd']
        require(remaining_usd is None or Decimal(str(remaining_usd)) * 1_000_000 >= maximum['cost_microusd'],
                'authenticated_key_limit_below_pilot_reservation_ceiling')
        checkpoint()
        if not execute:
            return report

        with (patch.object(model_accounting, 'reserve', observe_guard(guarded_reserve)),
              patch.object(pool_manager, '_reserve_key', observe_guard(guarded_key_reserve)),
              patch.object(RequestMetrics, 'post', observe_guard(guarded_post))):
            evidence_ids = await catalog_projections(sid, owner, case, provenance)
            offered = {evidence_ids[row['id']]: {'id': evidence_ids[row['id']], 'summary': row['text'],
                        'command': '', 'provenance': SOURCE} for row in case['observations']}
            report['cases'][CASE_ID]['evidence'] = evidence_ids
            parent = (await team_store.create(sid, owner, CreateTask(
                request_id=uuid.uuid5(uuid.NAMESPACE_URL, f'aria-v2-passive-task:{sid}:{PACKET_SHA256}:{CASE_ID}'),
                task=TaskSpec(owner_role='correlation', internal_review='analyze', require_all_evidence=True,
                    evidence_inputs=list(evidence_ids.values()), objective=CONCLUSION + case['claim'],
                    expected_output='One disposition with attributed citations and missing evidence',
                    completion_criteria=['Cite all supplied observations', 'Explain uncertainty when applicable'],
                    budget={'max_attempts': 1, 'max_model_calls': 1, 'max_tokens': MAX_TASK_TOKENS}))))['data']
            record = await stage(parent, offered)
            record['score'] = score_specialist(reference, record['result']['hypotheses'][0], evidence_ids)
            checkpoint()
            require('receipt' in record, record.get('receipt_issue', 'provider_receipt_incomplete'))
            require(not (await model_accounting.status(sid, owner))['usage'].get('stopped'),
                    'accounting_stopped_after_dispatch')
        require(sha256(CORPUS.read_bytes()).hexdigest() == CORPUS_SHA256, 'corpus_changed_during_run')
    except PilotStop as exc:
        report['stop'] = str(exc)
    except HTTPException as exc:
        code = exc.detail.get('code') if isinstance(exc.detail, dict) else None
        report['stop'] = f'aria_http_{exc.status_code}' + (f':{code}' if code else '')
    except Exception as exc:
        report['stop'] = type(exc).__name__
    finally:
        response_output_limit.reset(output_cap)
        openrouter_only.reset(phase)
        if owner is not None:
            try:
                final = await model_accounting.status(sid, owner)
                report['after'] = {'admission': final['admission'], 'usage': usage_view(final),
                    'approval_unchanged': initial.get('approved_at') == final['approved_at']
                    and initial.get('limits') == final['limits']}
            except Exception as exc:
                report['after_readback_error'] = type(exc).__name__
        report['completed_at'] = datetime.now(timezone.utc).isoformat()
        report['elapsed_seconds'] = round(perf_counter() - start, 3)
        checkpoint()
    return report


def main() -> None:
    from memory.database_models import engine

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--session', type=uuid.UUID, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--execute', action='store_true', help='Allow at most one physical inference call for C12')
    args = parser.parse_args()

    async def execute() -> dict:
        try:
            return await run(str(args.session), args.output, args.execute)
        finally:
            await engine.dispose()

    report = asyncio.run(execute())
    print(json.dumps({'artifact': str(args.output / 'result.json'), 'stop': report['stop'],
                      'physical_calls': len(report['physical_requests'])}))
    if report['stop']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
