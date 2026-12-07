"""SQL-serialized accounting for every physical OpenRouter call.

Reservations are never refunded: missing usage, crashes and cancelled calls remain
charged at their declared ceiling. New attempts require authenticated expiring
provider quotes. Historical attempts remain readable and reconcilable.
"""
from contextvars import ContextVar
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import re
import uuid
from typing import Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from memory.access_scope import DEFENSIVE_ASSISTANCE
from memory.database_models import (
    AutonomousCampaign, DecisionLog, PentestSession, UserAPIKey, async_session,
)
from memory.program_policy import owned_engagement
from memory.team_tasks import Strict, digest, public

engagement_context = ContextVar('aria_model_engagement', default=None)
task_context = ContextVar('aria_model_task', default=None)
model_request_context = ContextVar('aria_model_request', default=None)


def bound_model_context(sid: str, owner: str, run_id: str | None = None) -> dict:
    """Carry correlation only within the same owner/session; grant no authority."""
    parent = engagement_context.get()
    if run_id is None and isinstance(parent, dict) and parent.get('session_id') == sid and parent.get('owner') == owner:
        run_id = parent.get('run_id')
    result = {'session_id': sid, 'owner': owner}
    if isinstance(run_id, str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}', run_id):
        result['run_id'] = run_id
    return result

STOP_REASONS = frozenset({'', 'provider_overrun', 'unknown_usage',
                          'accounting_inconsistent'})
USAGE_FIELDS = ('calls', 'reserved_tokens', 'reserved_cost_microusd',
                'reported_tokens', 'reported_cost_microusd',
                'unknown_usage_calls', 'unknown_cost_calls')
MAX_ATTEMPTS = 100
RESERVED_SETTLEMENT_BASIS = 'settled at full reservation (conservative)'
PROVIDER_SETTLEMENT_BASIS = 'verified OpenRouter generation receipt'


class Tariff(Strict):
    provider: Literal['groq', 'gemini', 'openrouter']
    model: str = Field(min_length=1, max_length=200)
    # Conservative combined input/output rate in micro-USD per million tokens.
    microusd_per_million: int = Field(ge=1, le=10000000000)
    quote_id: str | None = Field(default=None, max_length=36)


class ModelLimits(Strict):
    max_calls: int = Field(default=20, ge=0, le=10000)
    max_tokens: int = Field(default=200000, ge=0, le=100000000)
    max_cost_microusd: int = Field(default=2000000, ge=0, le=1000000000)
    tariffs: list[Tariff] = Field(default_factory=list, max_length=100)


    @model_validator(mode='after')
    def unique_tariffs(self):
        keys = [(tariff.provider, tariff.model) for tariff in self.tariffs]
        if len(keys) != len(set(keys)):
            raise ValueError('Use exactly one tariff per provider/model')
        return self


def _budget_revision(sid: str, metadata: dict) -> str:
    return digest({'session_id': sid, 'limits': metadata.get('model_limits'),
                   'approved_at': metadata.get('model_budget_approved_at')})


def reservation_ceiling(prompt: str, system: str, rate: int) -> tuple[int, int]:
    # Conservative byte-based bound plus framing allowance and output maximum.
    tokens = len((prompt + system).encode()) + 8192
    return tokens, (tokens * rate + 999999) // 1000000


def _read_usage(value) -> tuple[dict, bool]:
    """Canonicalise a model-usage ledger, reporting any untrusted field."""
    if value is None:
        return {**{field: 0 for field in USAGE_FIELDS},
                'stopped': False, 'stop_reason': ''}, False
    if not isinstance(value, dict):
        return {**{field: 0 for field in USAGE_FIELDS},
                'stopped': True, 'stop_reason': 'accounting_inconsistent'}, True
    invalid = False
    usage: dict = {}
    for field in USAGE_FIELDS:
        item = value.get(field, 0)
        if type(item) is int and item >= 0:
            usage[field] = item
        else:
            usage[field] = 0
            invalid = True
    stopped = value.get('stopped', False)
    if type(stopped) is not bool:
        stopped = True
        invalid = True
    stop_reason = value.get('stop_reason', '')
    if not isinstance(stop_reason, str) or stop_reason not in STOP_REASONS:
        stop_reason = 'accounting_inconsistent'
        invalid = True
    usage.update(stopped=stopped, stop_reason=stop_reason)
    if usage['reported_tokens'] > usage['reserved_tokens'] or (
            usage['reported_cost_microusd'] > usage['reserved_cost_microusd']):
        usage['stopped'] = True
        usage['stop_reason'] = 'accounting_inconsistent'
        invalid = True
    return usage, invalid


def admission_snapshot(metadata: dict, limits: ModelLimits, selection: dict) -> dict:
    """Explain hard lower bounds using accounting inputs, without reserving anything."""
    usage, invalid = _read_usage(metadata.get('model_usage'))
    remaining = {resource: max(0, limit - usage[field])
                 for resource, limit, field in (
                     ('calls', limits.max_calls, 'calls'),
                     ('tokens', limits.max_tokens, 'reserved_tokens'),
                     ('cost_microusd', limits.max_cost_microusd, 'reserved_cost_microusd'))}
    provider, model = selection['provider'], selection['model']
    tariff = next((item for item in limits.tariffs if item.provider == provider and item.model == model), None)
    rate = tariff.microusd_per_million if provider == 'openrouter' and tariff else None
    minimum_tokens, minimum_cost = reservation_ceiling('', '', rate or 0)
    reasons = []
    if provider != 'openrouter':
        reasons.append('openrouter_required')
    if invalid:
        reasons.append('accounting_inconsistent')
    else:
        if usage['stopped']:
            reasons.append(usage['stop_reason'] or 'accounting_stopped')
        if remaining['calls'] < 1:
            reasons.append('call_limit')
        if remaining['tokens'] < minimum_tokens:
            reasons.append('token_reservation_floor')
        if rate is not None and remaining['cost_microusd'] < minimum_cost:
            reasons.append('cost_reservation_floor')
    prerequisites = []
    if provider == 'openrouter' and tariff is None:
        prerequisites.append('model_tariff_missing')
    elif provider == 'openrouter':
        from llm.provider_tariffs import checked_quote
        try:
            checked_quote(metadata, tariff)
        except (HTTPException, ValueError, TypeError, AttributeError, KeyError):
            prerequisites.append('model_tariff_invalid')
    return {'state': 'blocked' if reasons else 'undetermined', 'reasons': reasons,
            'configured_provider_prerequisites': prerequisites,
            'remaining': dict.fromkeys(remaining) if invalid else remaining,
            'minimum_tokens': minimum_tokens, 'minimum_cost_microusd': minimum_cost if rate is not None else None}


async def _stored_application_data_policy(db: AsyncSession, sid: str) -> tuple[dict | None, dict]:
    from memory.application_map import DataPolicy, unseal

    key = str(uuid.uuid5(uuid.NAMESPACE_URL, 'aria-application-map:' + sid))
    row = await db.get(DecisionLog, key)
    metadata = row.metadata_ if row is not None else None
    sealed = metadata.get('sealed') if isinstance(metadata, dict) else None
    try:
        if isinstance(sealed, str):
            state = unseal(sealed)
            policy = DataPolicy(expected_revision=state['revision'], **state['policy'])
            return state, {'state': 'configured', 'revision': policy.expected_revision,
                           **policy.model_dump(exclude={'expected_revision'})}
    except (InvalidToken, KeyError, TypeError, ValueError, AttributeError, RecursionError):
        pass
    return None, {'state': 'unavailable'}


def _recovery_usage(session: PentestSession) -> tuple[dict, dict, dict]:
    metadata = dict(session.metadata_ or {})
    raw = metadata.get('model_usage')
    used, invalid = _read_usage(raw)
    if invalid or not used['stopped'] or used['stop_reason'] != 'unknown_usage':
        raise HTTPException(409, 'Only accounting stopped for unknown usage can be reconciled')
    return metadata, dict(raw), used


def _needs_settlement(attempt: dict) -> bool:
    state = attempt.get('state')
    if state not in ('failed', 'succeeded') or attempt.get('reconciliation'):
        return False
    unknown_tokens = attempt.get('reported_tokens') is None
    return (unknown_tokens and state == 'succeeded') or (
        attempt.get('provider') == 'openrouter' and (unknown_tokens or attempt.get('reported_cost_microusd') is None))


async def _recovery_attempts(db: AsyncSession, sid: str, owner: str, used: dict) -> dict[str, DecisionLog]:
    rows = (await db.execute(select(DecisionLog).where(
        DecisionLog.session_id == sid, DecisionLog.user_id == owner,
        DecisionLog.decision_type == 'model_attempt'))).scalars().all()
    attempts = {row.id: row for row in rows}
    if (len(attempts) != used['calls'] or any(not isinstance(row.metadata_, dict)
            or row.metadata_.get('id') != row.id
            or row.metadata_.get('state') not in ('reserved', 'failed', 'succeeded') for row in rows)):
        raise HTTPException(409, 'Attempt history does not match the accounting ledger')
    terminal = [row.metadata_ for row in rows if row.metadata_['state'] != 'reserved']
    for field, counter in (('reported_tokens', 'unknown_usage_calls'), ('reported_cost_microusd', 'unknown_cost_calls')):
        values = [attempt.get(field) for attempt in terminal]
        if (sum(value is None for value in values) != used[counter]
                or any(value is not None and (type(value) is not int or value < 0) for value in values)):
            raise HTTPException(409, 'Attempt usage does not match the accounting ledger')
    return attempts


def _pending_attempts(attempts: dict[str, DecisionLog]) -> list[str]:
    return [key for key, row in attempts.items()
            if row.metadata_['state'] == 'reserved' or _needs_settlement(row.metadata_)]


def _mission_analysis_attempts(sid: str, owner: str, request_id: str):
    return (DecisionLog.session_id == sid, DecisionLog.user_id == owner,
            DecisionLog.decision_type == 'model_attempt',
            DecisionLog.metadata_['run_id'].as_string() == request_id)


def _uses_mission_model(session: PentestSession) -> bool:
    metadata = getattr(session, 'metadata_', None) or {}
    return (getattr(session, 'context_type', None) == DEFENSIVE_ASSISTANCE
            or metadata.get('cognition_configured') is True)


async def reconciled_analysis_attempt(db: AsyncSession, sid: str, owner: str,
                                      request_id: str, model: str) -> dict | None:
    """Check an abandoned analysis under the owned-session lock, without provider I/O."""
    attempts = (await db.scalars(select(DecisionLog.metadata_).where(
        *_mission_analysis_attempts(sid, owner, request_id)).limit(2))).all()
    if not attempts:
        return None
    attempt = attempts[0]
    if (len(attempts) != 1 or not isinstance(attempt, dict) or not attempt.get('id')
            or attempt.get('provider') != 'openrouter' or attempt.get('model') != model):
        raise HTTPException(409, 'The analysis model reservation is inconsistent')
    if attempt.get('state') not in {'failed', 'succeeded'} or _needs_settlement(attempt):
        raise HTTPException(409, 'Resolve the model reservation in accounting first')
    return {'attempt_id': attempt['id'], 'state': attempt['state']}


async def _mission_limits(db: AsyncSession, session: PentestSession, sid: str,
                          owner: str, limits: ModelLimits) -> tuple[ModelLimits, str | None]:
    if not _uses_mission_model(session):
        return limits, None
    from memory.mission_cognition import mission_cognition
    configuration = await mission_cognition.configuration_locked(db, sid, owner)
    if not configuration:
        return limits.model_copy(update={'max_cost_microusd': 0}), None
    cap = min(limits.max_cost_microusd, configuration['budget_microusd'])
    return limits.model_copy(update={'max_cost_microusd': cap}), configuration['model_id']


def _receipt_binding(attempt: dict) -> tuple[str, str, str]:
    from llm.openrouter_client import valid_generation_id

    ref = attempt.get('provider_usage')
    generation_id = ref.get('id') if isinstance(ref, dict) else None
    if attempt.get('provider') != 'openrouter' or not valid_generation_id(generation_id):
        raise HTTPException(409, {'code': 'model_provider_generation_missing',
                                  'message': 'The original attempt has no valid OpenRouter generation ID'})
    model = attempt.get('model')
    from llm.openrouter_routing import model_aliases
    tariff = attempt.get('tariff') if isinstance(attempt.get('tariff'), dict) else None
    if not isinstance(model, str) or not model or ref.get('model') not in model_aliases(model, tariff):
        raise HTTPException(409, 'The generation and attempt models do not match')
    key_id = attempt.get('provider_key_id')
    if not isinstance(key_id, str) or not 1 <= len(key_id) <= 36:
        raise HTTPException(409, {'code': 'model_provider_key_unavailable',
                                  'message': 'The original OpenRouter key record is unavailable'})
    return generation_id, model, key_id


def _receipt_matches(attempt: dict, receipt: dict) -> bool:
    for existing, verified in (('reported_tokens', 'total_tokens'), ('reported_cost_microusd', 'cost_microusd'),
                               ('input_tokens', 'prompt_tokens'), ('output_tokens', 'completion_tokens')):
        value = attempt.get(existing)
        if value is not None and value != receipt.get(verified):
            return False
    cost = (attempt.get('provider_usage') or {}).get('cost')
    try:
        return cost is None or Decimal(cost) == Decimal(receipt['cost'])
    except (InvalidOperation, KeyError, TypeError, ValueError):
        return False


class ModelAccounting:
    async def configure(self, sid: str, owner: str, limits: ModelLimits, *, expected_revision: str | None = None) -> dict:
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            metadata = dict(session.metadata_ or {})
            if expected_revision is not None and expected_revision != _budget_revision(sid, metadata):
                raise HTTPException(409, {'code': 'model_budget_stale',
                                          'message': 'The model budget changed. Reload it before approving new limits.'})
            if any(tariff.provider != 'openrouter' for tariff in limits.tariffs):
                raise HTTPException(409, {'code': 'openrouter_required',
                                          'message': 'Approve pricing for OpenRouter models only'})
            if _uses_mission_model(session) and limits.tariffs:
                _, selected_model = await _mission_limits(db, session, sid, owner, limits)
                if any(tariff.model != selected_model for tariff in limits.tariffs):
                    raise HTTPException(409, {'code': 'mission_model_purpose_required',
                                              'message': 'Approve pricing only for the fixed mission OpenRouter model'})
            from llm.provider_tariffs import checked_quote
            for tariff in limits.tariffs:
                checked_quote(metadata, tariff)
            metadata['model_limits'] = limits.model_dump()
            metadata['model_budget_approved_at'] = datetime.now(timezone.utc).isoformat()
            metadata['model_budget_source'] = 'owner'   # tariffs now change only with owner approval
            session.metadata_ = metadata  # Counters and reservations are retained.
            db.add(DecisionLog(session_id=sid, user_id=owner, decision_type='model_limits',
                               human_involved=True, metadata_=limits.model_dump()))
            await db.commit()
            return limits.model_dump()

    async def reserve(self, owner: str, provider: str, model: str, prompt: str, system: str, *,
                      check_only: bool = False, provider_key_id: str | None = None) -> dict:
        from config.settings import settings
        from llm.mission_understanding import mission_extraction
        from llm.planner_errors import public_error
        from llm.provider_tariffs import checked_quote, valid_mission_model

        context = engagement_context.get()
        if not context or context['owner'] != owner:
            raise HTTPException(403, 'An owner-bound model engagement is required')
        extraction = mission_extraction.get()
        if provider != 'openrouter' or (settings.LLM_ROUTING == 'local' and extraction is None):
            raise HTTPException(409, {'code': 'openrouter_required', 'message': public_error('openrouter_required')})
        if not valid_mission_model(model):
            raise HTTPException(409, {'code': 'model_not_configured', 'message': public_error('model_not_configured')})
        sid = context['session_id']
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            metadata = dict(session.metadata_ or {})
            from llm.saved_review_privacy import saved_review
            if _uses_mission_model(session) and extraction is None:
                raise HTTPException(403, {'code': 'mission_model_purpose_required',
                                          'message': 'Model access requires a consented mission analysis'})
            mission_cap = None
            if extraction:
                from memory.mission_context import require_reference_sharing
                from memory.mission_cognition import mission_cognition
                state = await mission_cognition.analysis_state_locked(db, sid, owner)
                configuration = state.get('configuration') if state else None
                pending = state.get('analysis_request') if state else None
                if (not configuration or not pending or state['status'] != 'active'
                        or pending['status'] != 'pending' or pending['generation'] != state['generation']
                        or pending['id'] != extraction.request_id or pending['role'] != extraction.role
                        or pending.get('excerpt_sha256') != extraction.excerpt_sha256
                        or model != extraction.model
                        or model != configuration['model_id'] or model != pending['model_id']):
                    raise HTTPException(409, {'code': 'mission_analysis_stale',
                                              'message': 'The mission model request is absent or superseded'})
                await require_reference_sharing(db, owner, state.get('intake'))
                previous = await db.scalar(select(DecisionLog.id).where(
                    *_mission_analysis_attempts(sid, owner, extraction.request_id)).limit(1))
                if previous is not None:
                    raise HTTPException(409, {'code': 'mission_analysis_stale',
                                              'message': 'This request already has a recorded model reservation'})
                if pending.get('passage') is not None:
                    try:
                        retained = await mission_cognition.analysis_passage_locked(db, sid, owner, state, pending['passage'])
                        if retained != extraction.excerpt:
                            raise HTTPException(409, 'The retained text no longer matches the approved excerpt')
                    except HTTPException as error:
                        if error.status_code != 409:
                            raise
                        raise HTTPException(409, {'code': 'mission_analysis_stale',
                                                  'message': 'The approved passage is no longer available'}) from None
                mission_cap = configuration['budget_microusd']
            if (saved_review.get() or extraction) and (not metadata.get('model_budget_approved_at') or
                                                       not isinstance(metadata.get('model_limits'), dict)):
                raise HTTPException(409, {'code': 'model_budget_approval_required',
                                          'message': 'Approve a model budget before requesting model analysis'})
            from memory.engagement_profiles import stored_profile
            profile = stored_profile(getattr(session, 'scope', None) or {})
            if profile and profile.get('model_sharing') != 'redacted_metadata':
                # A profile can only restrict sharing; it never relaxes the application data policy.
                raise HTTPException(403, {'code': 'model_provider_sharing_denied',
                                          'message': 'The engagement authorization profile denies model provider sharing'})
            if metadata.get('application_mapping'):
                from memory.application_map import known_secrets
                state, policy = await _stored_application_data_policy(db, sid)
                if state is None:
                    raise HTTPException(403, 'Application data consent is unavailable')
                if policy['provider_sharing'] != 'redacted_metadata':
                    raise HTTPException(403, {'code': 'model_provider_sharing_denied',
                                              'message': 'Application map policy denies model provider sharing'})
                sharing_input = prompt + system + (extraction.excerpt if extraction else '')
                if any(secret and secret in sharing_input for secret in known_secrets(state)):
                    raise HTTPException(403, 'Registered identity credential cannot enter provider context')
            limits = ModelLimits.model_validate(metadata.get('model_limits', {}))
            tariffs = [t for t in limits.tariffs if t.provider == provider and t.model == model]
            if len(tariffs) != 1:
                raise HTTPException(409, {'code': 'model_tariff_missing', 'message': 'Approve the tariff for this OpenRouter model'})
            quote = checked_quote(metadata, tariffs[0])
            from llm.base_llm import response_schema
            schema_text = json.dumps(response_schema.get() or {}, ensure_ascii=True)
            tokens, cost = reservation_ceiling(prompt, system + schema_text, tariffs[0].microusd_per_million)
            raw_usage = metadata.get('model_usage')
            used, invalid = _read_usage(raw_usage)
            if isinstance(raw_usage, dict) and isinstance(raw_usage.get('tasks'), dict):
                used['tasks'] = dict(raw_usage['tasks'])
            if invalid:
                raise HTTPException(409, {
                    'code': 'model_accounting_inconsistent',
                    'message': 'Engagement model accounting cannot be trusted; calls are denied'})
            if used['stopped']:
                inconsistent = used['stop_reason'] in {'unknown_usage',
                                                       'accounting_inconsistent'}
                raise HTTPException(409 if inconsistent else 429, {
                    'code': ('model_accounting_inconsistent' if inconsistent
                             else 'model_budget_exhausted'),
                    'message': ('Engagement accounting stopped after unknown usage'
                                if inconsistent
                                else 'Engagement model budget exhausted')})
            cost_cap = min(limits.max_cost_microusd, mission_cap) if mission_cap is not None else limits.max_cost_microusd
            if (used['calls'] + 1 > limits.max_calls
                    or used['reserved_tokens'] + tokens > limits.max_tokens
                    or used['reserved_cost_microusd'] + cost > cost_cap):
                raise HTTPException(429, {'code': 'model_budget_exhausted', 'message': 'Engagement model budget exhausted'})
            campaign_id = metadata.get('active_campaign_id')
            if campaign_id:
                # The campaign ledger is enforced in the same transaction as the
                # per-session reservation; a denial prevents both and the call.
                from memory.campaign_store import reserve_campaign_usage
                await reserve_campaign_usage(
                    db, campaign_id=campaign_id, session_id=sid, owner_id=owner,
                    tokens=tokens, cost_microusd=cost, check_only=check_only)
            task = task_context.get()
            if task:
                # Resolve the authoritative task from its immutable transitions.
                from memory.team_tasks import team_store, materialize
                state = materialize(await team_store._events(db, sid))
                record = state['tasks'].get(task['id'])
                if not record or record['state'] != 'running' or record.get('run_id') != task['run_id']:
                    raise HTTPException(409, {'code': 'task_not_running', 'message': 'Task cancelled or superseded before provider call'})
                task_used = dict((used.get('tasks') or {}).get(task['id']) or {})
                if (task_used.get('calls', 0) + 1 > record['budget']['max_model_calls']
                        or task_used.get('reserved_tokens', 0) + tokens > record['budget']['max_tokens']):
                    raise HTTPException(429, {'code': 'task_model_budget_exhausted', 'message': 'Task model budget exhausted'})
                if check_only:
                    return {'ready': True}
                task_used.update(calls=task_used.get('calls', 0) + 1,
                                 reserved_tokens=task_used.get('reserved_tokens', 0) + tokens)
                used['tasks'] = {**used.get('tasks', {}), task['id']: task_used}
            if check_only:
                return {'ready': True}
            used.update(calls=used.get('calls', 0) + 1,
                        reserved_tokens=used.get('reserved_tokens', 0) + tokens,
                        reserved_cost_microusd=used.get('reserved_cost_microusd', 0) + cost)
            metadata['model_usage'] = used
            session.metadata_ = metadata
            attempt = {'id': str(uuid.uuid4()), 'session_id': sid, 'owner': owner,
                       'campaign_id': campaign_id, 'task_id': task['id'] if task else None,
                       'run_id': bound_model_context(sid, owner).get('run_id'),
                       'task_run_id': task['run_id'] if task else None,
                       'provider': provider, 'model': model,
                       'reserved_tokens': tokens, 'reserved_cost_microusd': cost,
                       'timestamp': datetime.now(timezone.utc).isoformat(), 'state': 'reserved'}
            logical = model_request_context.get()
            if isinstance(logical, dict):
                attempt['logical_request_id'] = logical['id']
                attempt['attempt_index'] = logical['reserved_attempts'] + 1
            attempt['tariff'] = quote
            if provider_key_id is not None:
                attempt['provider_key_id'] = provider_key_id
            db.add(DecisionLog(id=attempt['id'], session_id=sid, user_id=owner,
                               decision_type='model_attempt', metadata_=attempt))
            await db.commit()  # Required before physical provider I/O.
            if isinstance(logical, dict):
                logical['reserved_attempts'] = attempt['attempt_index']
            return attempt

    async def settle(self, attempt: dict, result: dict) -> None:
        async with async_session() as db:
            session = (await db.execute(select(PentestSession).where(
                PentestSession.id == attempt['session_id'], PentestSession.user_id == attempt['owner'])
                .with_for_update())).scalar_one()
            row = await db.get(DecisionLog, attempt['id'])
            stored_attempt = row.metadata_ if row is not None else None
            if row is None or not isinstance(stored_attempt, dict) or stored_attempt.get('state') != 'reserved':
                return
            if (row.session_id != attempt['session_id'] or row.user_id != attempt['owner']
                    or row.decision_type != 'model_attempt' or stored_attempt.get('id') != row.id):
                raise HTTPException(409, 'Settlement does not match the owner-bound attempt')
            tokens = result.get('tokens_used')
            tokens = tokens if type(tokens) is int and tokens >= 0 else None
            cost = result.get('cost_microusd')
            cost = cost if type(cost) is int and cost >= 0 else None
            success = bool(result.get('success'))
            metadata = dict(session.metadata_ or {})
            used = dict(metadata.get('model_usage') or {})
            used['reported_tokens'] = int(used.get('reported_tokens', 0) or 0) + (tokens or 0)
            used['reported_cost_microusd'] = int(used.get('reported_cost_microusd', 0) or 0) + (cost or 0)
            used['unknown_usage_calls'] = int(used.get('unknown_usage_calls', 0) or 0) + int(tokens is None)
            used['unknown_cost_calls'] = int(used.get('unknown_cost_calls', 0) or 0) + int(cost is None)
            # A provider exceeding a declared ceiling stops all later calls.
            if ((tokens is not None and tokens > stored_attempt['reserved_tokens'])
                    or (cost is not None and cost > stored_attempt['reserved_cost_microusd'])):
                used['stopped'] = True
                used['stop_reason'] = 'provider_overrun'
            # Unknown OpenRouter usage or cost stops all later calls, including
            # failures that may have reached the provider before timing out.
            elif ((success and tokens is None) or (stored_attempt.get('provider') == 'openrouter'
                    and (tokens is None or cost is None))) and not used.get('stopped'):
                used['stopped'] = True
                used['stop_reason'] = 'unknown_usage'
            metadata['model_usage'] = used
            session.metadata_ = metadata

            campaign_id = stored_attempt.get('campaign_id')
            if campaign_id:
                from memory.campaign_store import (
                    CampaignValidationError, apply_settlement,
                )
                campaign_row = (await db.execute(select(AutonomousCampaign).where(
                    AutonomousCampaign.id == campaign_id,
                    AutonomousCampaign.session_id == attempt['session_id'],
                    AutonomousCampaign.owner_id == attempt['owner'],
                ).with_for_update())).scalar_one_or_none()
                if campaign_row is None:
                    used['stopped'] = True
                    used['stop_reason'] = 'accounting_inconsistent'
                else:
                    try:
                        campaign_row.usage = apply_settlement(
                            campaign_row.usage,
                            reserved_tokens=stored_attempt['reserved_tokens'],
                            reserved_cost_microusd=stored_attempt['reserved_cost_microusd'],
                            reported_tokens=tokens,
                            reported_cost_microusd=cost,
                            success=success)
                        campaign_row.updated_at = datetime.now(
                            timezone.utc).replace(tzinfo=None)
                    except CampaignValidationError:
                        used['stopped'] = True
                        used['stop_reason'] = 'accounting_inconsistent'
                metadata['model_usage'] = used
                session.metadata_ = metadata
            settled = {**stored_attempt, 'state': 'succeeded' if success else 'failed',
                             'error_code': str(result.get('error', ''))[:100],
                             'reported_tokens': tokens, 'reported_cost_microusd': cost,
                             'provider_usage': result.get('provider_usage'),
                             'provider_error': (result.get('provider_error')
                                                if isinstance(result.get('provider_error'), dict) else None),
                             'finished_at': datetime.now(timezone.utc).isoformat()}
            from llm.request_metrics import safe_timings
            def token_count(key):
                count = result.get(key)
                return count if type(count) is int and count >= 0 else None
            settled.update(input_tokens=token_count('input_tokens'),
                output_tokens=token_count('output_tokens'),
                timings=safe_timings(result.get('timings')))
            row.metadata_ = settled
            await db.commit()

    async def usage_summary(self, sid: str, owner: str) -> dict:
        """Bounded accounting summary for monitoring; never lists attempts."""
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            metadata = dict(session.metadata_ or {})
            usage, invalid = _read_usage(metadata.get('model_usage'))
            raw = metadata.get('model_usage')
            tasks = raw.get('tasks') if isinstance(raw, dict) else None
            if tasks is not None and not isinstance(tasks, dict):
                invalid = True
            try:
                limits, _ = await _mission_limits(db, session, sid, owner,
                                                 ModelLimits.model_validate(metadata.get('model_limits', {})))
                limits = limits.model_dump()
            except Exception:  # noqa: BLE001 - monitoring must stay readable
                limits = {}
                invalid = True
            return {
                'schema': 'aria.model.usage.v1',
                'limits': limits,
                'usage': {field: usage[field] for field in USAGE_FIELDS},
                'stopped': bool(usage.get('stopped')),
                'stop_reason': usage.get('stop_reason', ''),
                'task_ledgers': len(tasks) if isinstance(tasks, dict) else 0,
                'invalid': invalid,
                'cost_basis': ('Verified OpenRouter quotes or owner-entered tariffs; '
                               'actual usage may be unknown. Reservations never refunded.'),
            }

    async def status(self, sid: str, owner: str) -> dict:
        from config.settings import settings
        from llm.provider_tariffs import valid_mission_model

        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            rows = (await db.execute(select(DecisionLog).where(DecisionLog.session_id == sid, DecisionLog.user_id == owner,
                DecisionLog.decision_type == 'model_attempt').order_by(
                DecisionLog.created_at.desc(), DecisionLog.id.desc()).limit(MAX_ATTEMPTS))).scalars().all()
            metadata = session.metadata_ or {}
            limits = ModelLimits.model_validate(metadata.get('model_limits', {}))
            limits, mission_model = await _mission_limits(db, session, sid, owner, limits)
            pinned = _uses_mission_model(session)
            selection = {'provider': 'openrouter', 'model': mission_model if pinned else settings.OPENROUTER_MODEL}
            admission = admission_snapshot(metadata, limits, selection)
            if not pinned and settings.LLM_ROUTING == 'local':
                admission['reasons'].append('openrouter_required')
            elif not valid_mission_model(selection['model']):
                admission['reasons'].append('model_not_configured')
            policy = {'state': 'unconfigured'}
            from memory.engagement_profiles import stored_profile
            profile = stored_profile(getattr(session, 'scope', None) or {})
            if profile and profile.get('model_sharing') != 'redacted_metadata':
                admission['reasons'].append('profile_model_sharing_denied')
            if metadata.get('application_mapping'):
                state, policy = await _stored_application_data_policy(db, sid)
                if state is None:
                    admission['reasons'].append('model_provider_sharing_unavailable')
                elif policy['provider_sharing'] != 'redacted_metadata':
                    admission['reasons'].append('model_provider_sharing_denied')
            if admission['reasons']:
                admission['state'] = 'blocked'
            return {'limits': limits.model_dump(), 'configured_selection': selection,
                    'admission': admission, 'application_data_policy': policy,
                    'tariff_quotes': metadata.get('model_tariffs', {}),
                    'revision': _budget_revision(sid, metadata),
                    'approved_at': metadata.get('model_budget_approved_at'),
                    'usage': metadata.get('model_usage', {}),
                    'attempts': [{key: value for key, value in row.metadata_.items() if key != 'provider_key_id'}
                                 if isinstance(row.metadata_, dict) else row.metadata_ for row in reversed(rows)],
                    'attempts_limit': MAX_ATTEMPTS,
                    'cost_basis': 'Recorded totals can include owner-approved reservation estimates. '
                                  'Attempt receipts and estimates are recorded separately. Reservations never refunded.'}


    async def _provider_receipt(self, sid: str, owner: str, attempt_id: str) -> tuple[tuple[str, str, str], dict]:
        from llm.openrouter_client import fetch_generation_usage
        from llm.pool_manager import pool_manager

        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            _recovery_usage(session)
            row = await db.get(DecisionLog, attempt_id)
            if (not row or row.session_id != sid or row.user_id != owner
                    or row.decision_type != 'model_attempt' or not isinstance(row.metadata_, dict)
                    or row.metadata_.get('id') != row.id or not _needs_settlement(row.metadata_)):
                raise HTTPException(409, 'Attempt has no outstanding unknown usage in this engagement')
            binding = _receipt_binding(row.metadata_)
            generation_id, model, key_id = binding
            key = await db.get(UserAPIKey, key_id)
            if not key or key.user_id != owner or key.provider != 'openrouter' or not key.is_active:
                raise HTTPException(409, {'code': 'model_provider_key_unavailable',
                                          'message': 'The original OpenRouter key is unavailable'})
            try:
                credential = pool_manager.decrypt_key(key.encrypted_key)
            except ValueError:
                raise HTTPException(409, {'code': 'model_provider_key_unavailable',
                                          'message': 'The original OpenRouter key is unavailable'}) from None
        # Provider metadata reads run outside the transaction. The write path
        # rechecks this binding and the unsettled state under the engagement lock.
        from llm.openrouter_routing import model_aliases
        tariff = row.metadata_.get('tariff') if isinstance(row.metadata_.get('tariff'), dict) else None
        return binding, await fetch_generation_usage(credential, generation_id, model, model_aliases(model, tariff))

    async def reconcile_unknown(self, sid: str, owner: str, attempt_id: str, reason: str,
                                evidence: dict | None = None, *,
                                method: Literal['reserved', 'provider_receipt'] = 'reserved') -> dict:
        """Require an owner decision and fill only the missing accounting dimensions.

        The original counters and response evidence on the attempt are immutable.
        The existing aggregate includes both actual usage and conservative estimates.
        """
        if not isinstance(reason, str) or not reason.strip():
            raise HTTPException(422, 'A reconciliation reason is required')
        if method not in ('reserved', 'provider_receipt'):
            raise HTTPException(422, 'Unknown reconciliation method')
        binding, receipt = (await self._provider_receipt(sid, owner, attempt_id)
                            if method == 'provider_receipt' else (None, None))
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            metadata, raw, used = _recovery_usage(session)
            attempts = await _recovery_attempts(db, sid, owner, used)
            row = attempts.get(attempt_id)
            if not row or not _needs_settlement(row.metadata_):
                raise HTTPException(409, 'Attempt has no outstanding unknown usage in this engagement')
            attempt = row.metadata_
            if binding and binding != _receipt_binding(attempt):
                raise HTTPException(409, 'The original generation binding changed during verification')

            reserve_tokens, reserve_cost = attempt['reserved_tokens'], attempt['reserved_cost_microusd']
            input_tokens, input_cost = attempt.get('reported_tokens'), attempt.get('reported_cost_microusd')
            if receipt is not None and not _receipt_matches(attempt, receipt):
                raise HTTPException(409, {'code': 'model_provider_receipt_mismatch',
                                          'message': 'OpenRouter usage conflicts with an already reported value'})
            confirmed_tokens = receipt['total_tokens'] if receipt is not None else input_tokens
            confirmed_cost = receipt['cost_microusd'] if receipt is not None else input_cost
            estimated_tokens = reserve_tokens if confirmed_tokens is None else None
            estimated_cost = reserve_cost if confirmed_cost is None else None
            tokens = estimated_tokens if confirmed_tokens is None else confirmed_tokens
            cost = estimated_cost if confirmed_cost is None else confirmed_cost
            if input_tokens is None:
                raw['reported_tokens'] = used['reported_tokens'] + tokens
            if input_cost is None:
                raw['reported_cost_microusd'] = used['reported_cost_microusd'] + cost

            # Preserve receipts separately from estimator values and keep all
            # reservations in force even when a provider confirms zero usage.
            record = {'attempt_id': attempt_id, 'settled_tokens': tokens, 'settled_cost_microusd': cost,
                      'confirmed_tokens': confirmed_tokens, 'confirmed_cost_microusd': confirmed_cost,
                      'estimated_tokens': estimated_tokens, 'estimated_cost_microusd': estimated_cost,
                      'basis': PROVIDER_SETTLEMENT_BASIS if receipt is not None else RESERVED_SETTLEMENT_BASIS,
                      'reason': public(reason.strip()[:2000]), 'evidence': public(evidence or {}), 'actor': owner}
            if receipt is not None:
                record['provider_receipt'] = receipt
            row.metadata_ = {**attempt, 'reconciliation': record}
            if tokens > reserve_tokens or cost > reserve_cost:
                raw['stopped'], raw['stop_reason'] = True, 'provider_overrun'
            elif not _pending_attempts(attempts):
                raw['stopped'], raw['stop_reason'] = False, ''
            record['resumed'] = not raw['stopped']
            metadata['model_usage'] = raw
            session.metadata_ = metadata
            db.add(DecisionLog(session_id=sid, user_id=owner, decision_type='model_accounting_reconciled',
                               human_involved=True, human_decision='settle_provider' if receipt is not None
                               else 'settle_reserved', metadata_=record))
            await db.commit()
            return {'usage': raw, 'reconciliation': record}

    async def resume_if_settled(self, sid: str, owner: str, reason: str) -> dict:
        """Owner resumes after all unresolved reservations have been reviewed."""
        if not isinstance(reason, str) or not reason.strip():
            raise HTTPException(422, 'A resume reason is required')
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            metadata, raw, used = _recovery_usage(session)
            attempts = await _recovery_attempts(db, sid, owner, used)
            if pending := _pending_attempts(attempts):
                raise HTTPException(409, {'code': 'unsettled_attempts', 'attempts': pending})
            raw['stopped'], raw['stop_reason'] = False, ''
            metadata['model_usage'] = raw
            session.metadata_ = metadata
            record = {'settled_attempts': sum(bool(row.metadata_.get('reconciliation')) for row in attempts.values()),
                      'unknown_usage_calls': used['unknown_usage_calls'],
                      'reason': public(reason.strip()[:2000]), 'actor': owner}
            db.add(DecisionLog(session_id=sid, user_id=owner, decision_type='model_accounting_resumed',
                               human_involved=True, human_decision='resume', metadata_=record))
            await db.commit()
            return record

model_accounting = ModelAccounting()
