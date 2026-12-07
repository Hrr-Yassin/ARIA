"""Read-only Mission Control projections of owner-scoped retained records."""
from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import AwareDatetime, Field, ValidationError
from sqlalchemy import and_, func, or_, select

from agents.autonomous_engine import SUPPORTED_GOALS, autonomous_engine
from api.auth import TokenData, get_current_user
from api.session_access import get_accessible_session
from llm.engagement_budget import (
    MAX_ATTEMPTS, PROVIDER_SETTLEMENT_BASIS, RESERVED_SETTLEMENT_BASIS, USAGE_FIELDS, model_accounting,
)
from llm.openrouter_client import valid_generation_id
from llm.openrouter_routing import model_aliases
from llm.planner_errors import failure_origin
from llm.request_metrics import safe_timings
from memory.campaign_observability import MAX_EVENTS, operations_view
from memory.campaign_store import LIVE_STATES, TERMINAL_STATES, campaign_store
from memory.command_registry import command_registry
from memory.database_models import AutonomousCampaign, AutonomousRun, DecisionLog, PentestSession, WebAction, async_session
from memory.team_tasks import Strict, team_store
from memory.worker_jobs import STATES
from orchestrator.intent_engine import GOAL_TYPE_MAP
from orchestrator.team_coordinator import team_coordinator

router = APIRouter()

RecordID = Annotated[str, Field(min_length=1, max_length=100, pattern=r'^[A-Za-z0-9._:-]+$')]
Source = Literal['team', 'campaign']
CAPTURED_STAGES = {
    'tasks': 'Agent task', 'evidence': 'Evidence', 'coverage': 'Verification',
    'verification_findings': 'Verification', 'research_hypotheses': 'Planning',
    'research_models': 'Observation', 'investigation_reasoning': 'Planning', 'orchestration_plans': 'Planning', 'knowledge': 'Observation',
    'report_drafts': 'Review', 'report_signoffs': 'Review', 'report_outcomes': 'Outcome',
    'report_retests': 'Verification', 'report_correspondence': 'Review',
}
CAMPAIGN_STAGES = {
    'campaign_created': 'Objective', 'campaign_step_succeeded': 'Observation',
    'campaign_completed': 'Outcome', 'campaign_cancelled': 'Outcome',
    'campaign_failed': 'Outcome', 'campaign_stopped': 'Outcome',
}


class TimelineEvent(Strict):
    id: RecordID
    source: Source
    sequence: Annotated[int, Field(strict=True, ge=1)]
    timestamp: AwareDatetime
    kind: RecordID
    stage: str
    session_id: RecordID
    entity_id: RecordID | None = None
    campaign_id: RecordID | None = None
    run_id: RecordID | None = None
    agent: RecordID | None = None
    task_id: RecordID | None = None
    job_id: RecordID | None = None
    state: RecordID | None = None
    previous_state: RecordID | None = None
    reason_code: RecordID | None = None
    correlation_id: RecordID | None = None
    evidence_ids: list[RecordID] = Field(default_factory=list, max_length=100)
    dependency_ids: list[RecordID] = Field(default_factory=list, max_length=50)


class EventPage(Strict):
    state: Literal['available', 'not_started', 'unavailable']
    cursor: int | None = None
    oldest: int | None = None
    has_more: bool = False
    has_older: bool = False
    gap: bool = False
    rejected_records: int = 0
    campaign_id: RecordID | None = None
    events: list[TimelineEvent] = Field(default_factory=list)


class Timeline(Strict):
    schema_version: Literal['aria.mission.events.v1'] = 'aria.mission.events.v1'
    team: EventPage
    campaign: EventPage


async def require_owner(sid: str, user: TokenData) -> None:
    session = await get_accessible_session(sid, user)
    if session.get('user_id') != user.user_id:
        raise HTTPException(403, 'Mission records are available to the session owner')


def identifier(value) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9._:-]{1,100}', value) else None


def references(data: dict, field: str, limit: int) -> list[str]:
    values = data.get(field)
    if not isinstance(values, list):
        return []
    return list(dict.fromkeys(clean for value in values[:limit] if (clean := identifier(value))))


def as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def team_event(sid: str, record: dict) -> TimelineEvent:
    kind = record['collection']
    data = record['data']
    entity = identifier(record.get('entity_id'))
    source_id = identifier(data.get('source_id')) if kind == 'evidence' and data.get('source_kind') == 'worker' else None
    refs = references(data, 'evidence_inputs', 100) if kind == 'tasks' else references(data, 'evidence_references', 100)
    if kind == 'evidence' and entity:
        refs = [entity]
    return TimelineEvent(id=record['id'], sequence=record['sequence'], timestamp=record['timestamp'],
        source='team', kind=kind, stage=CAPTURED_STAGES[kind], session_id=sid, entity_id=entity,
        agent=identifier(data.get('owner_role')), campaign_id=identifier(data.get('campaign_id')),
        run_id=identifier(data.get('run_id')), task_id=entity if kind == 'tasks' else None, job_id=source_id,
        state=identifier(data.get('state')), evidence_ids=refs,
        dependency_ids=references(data, 'dependencies', 50) if kind == 'tasks' else [])


async def get_team_page(sid: str, owner: str, after: int | None, limit: int,
                        before: int | None) -> EventPage:
    window = {'before': before} if before is not None else {}
    records, more = await team_store.event_page(sid, owner, after, limit, **window)
    events = []
    sequences = []
    rejected = 0
    for record in records:
        if isinstance(record, dict) and type(record.get('sequence')) is int and record['sequence'] > 0:
            sequences.append(record['sequence'])
        try:
            events.append(team_event(sid, record))
        except (ValidationError, AttributeError, KeyError, TypeError):
            rejected += 1
    previous = after if after is not None else (sequences[0] - 1 if sequences else 0)
    gap = any(seq - prior != 1 for prior, seq in zip([previous, *sequences], sequences))
    gap = gap or bool(before and sequences and sequences[-1] != before - 1)
    return EventPage(state='available', cursor=max(sequences, default=after or 0),
                     oldest=sequences[0] if sequences else None, has_more=bool(more and after is not None),
                     has_older=bool(more and after is None),
                     gap=gap or rejected > 0, rejected_records=rejected, events=events)


async def get_campaign_page(sid: str, owner: str, cid: str | None, after: int, limit: int) -> EventPage:
    row = await campaign_store.latest_for_session(sid)
    if row is None:
        return EventPage(state='not_started')
    if row.get('owner_id') != owner or not identifier(row.get('id')):
        raise HTTPException(403, 'Campaign access denied')
    return campaign_event_page(sid, row['id'], row.get('operations'), after, limit, same=cid == row['id'])


def campaign_event_page(sid: str, cid: str, operations: object, after: int, limit: int, *, same: bool = False) -> EventPage:
    raw = operations_view(operations, after=0)
    records = raw['events']
    oldest = records[0]['sequence'] if records else None
    rewound = bool(same and after > raw['next_cursor'])
    if not same or rewound or after == 0:
        selected = records[-limit:]
    else:
        selected = [record for record in records if record['sequence'] > after][:limit]
    cursor = selected[-1]['sequence'] if selected else (after if same and not rewound else 0)
    events = [TimelineEvent(id=r['id'], sequence=r['sequence'], timestamp=r['timestamp'], source='campaign',
        kind=r['event'], stage=CAMPAIGN_STAGES.get(r['event'], 'Campaign supervision'), session_id=sid,
        campaign_id=cid, state=identifier(r['to_state']), previous_state=identifier(r['from_state']),
        reason_code=identifier(r['reason_code']),
        correlation_id=identifier(r['correlation_id']), run_id=identifier(r['attributes'].get('run_id')))
        for r in selected]
    skipped = any(b['sequence'] != a['sequence'] + 1 for a, b in zip(records, records[1:]))
    return EventPage(state='available', cursor=cursor, oldest=oldest, campaign_id=cid,
                     has_more=cursor < raw['next_cursor'], events=events,
                     gap=skipped or rewound or bool(oldest and ((same and after and oldest > after + 1) or
                                                     (not same and oldest > 1))))


async def available_source(operation) -> EventPage:
    try:
        async with asyncio.timeout(4):
            return await operation
    except Exception:
        return EventPage(state='unavailable')


@router.get('/{sid}/events', response_model=Timeline)
async def timeline(sid: RecordID, response: Response,
                   team_after: int | None = Query(None, ge=0, le=2_147_483_647),
                   team_before: int | None = Query(None, ge=1, le=2_147_483_647),
                   campaign_after: int = Query(0, ge=0, le=1_000_000_000),
                   campaign_id: RecordID | None = Query(None), limit: int = Query(50, ge=1, le=100),
                   user: TokenData = Depends(get_current_user)) -> Timeline:
    await require_owner(sid, user)
    if team_after is not None and team_before is not None:
        raise HTTPException(422, 'Use either an older or a newer team cursor')
    response.headers['Cache-Control'] = 'no-store'
    team, campaign = await asyncio.gather(
        available_source(get_team_page(sid, user.user_id, team_after, limit, team_before)),
        available_source(get_campaign_page(sid, user.user_id, campaign_id, campaign_after, limit)))
    return Timeline(team=team, campaign=campaign)


class CampaignHistoryItem(Strict):
    id: RecordID
    state: str
    created_at: AwareDatetime
    updated_at: AwareDatetime


class CampaignHistoryPage(Strict):
    session_id: RecordID
    campaigns: list[CampaignHistoryItem]
    next_before: RecordID | None = None


def _owned_campaign_query(sid: str, owner: str, *columns):
    return select(*columns).join(PentestSession, PentestSession.id == AutonomousCampaign.session_id).where(
        AutonomousCampaign.session_id == sid, AutonomousCampaign.owner_id == owner, PentestSession.user_id == owner)


async def read_campaign_history(sid: str, owner: str, before: str | None, limit: int) -> CampaignHistoryPage:
    campaign = AutonomousCampaign
    query = _owned_campaign_query(sid, owner, campaign.id, campaign.state, campaign.created_at, campaign.updated_at)
    async with async_session() as db:
        if before is not None:
            anchor = query.with_only_columns(campaign.created_at).where(campaign.id == before)
            created = (await db.execute(anchor)).scalar_one_or_none()
            if created is None:
                raise HTTPException(404, 'Campaign history cursor not found')
            query = query.where(or_(campaign.created_at < created,
                                   and_(campaign.created_at == created, campaign.id < before)))
        rows = (await db.execute(query.order_by(campaign.created_at.desc(), campaign.id.desc()).limit(limit + 1))).all()
    campaigns = [CampaignHistoryItem(id=cid, state=state if state in LIVE_STATES | TERMINAL_STATES else 'unknown',
        created_at=as_utc(created), updated_at=as_utc(updated)) for cid, state, created, updated in rows[:limit]]
    return CampaignHistoryPage(session_id=sid, campaigns=campaigns,
        next_before=campaigns[-1].id if len(rows) > limit else None)


async def read_campaign_operations(sid: str, owner: str, cid: str) -> dict:
    query = _owned_campaign_query(sid, owner, AutonomousCampaign.operations).where(AutonomousCampaign.id == cid)
    async with async_session() as db:
        row = (await db.execute(query)).one_or_none()
    if row is None:
        raise HTTPException(404, 'Campaign not found')
    operations, = row
    if not isinstance(operations, dict):
        raise HTTPException(503, 'Campaign journal unavailable')
    return operations


@router.get('/{sid}/campaigns', response_model=CampaignHistoryPage)
async def campaign_history(sid: RecordID, response: Response, before: RecordID | None = Query(None),
                           limit: int = Query(25, ge=1, le=50),
                           user: TokenData = Depends(get_current_user)) -> CampaignHistoryPage:
    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    return await read_campaign_history(sid, user.user_id, before, limit)


@router.get('/{sid}/campaigns/{cid}/events', response_model=EventPage)
async def retained_campaign_events(sid: RecordID, cid: RecordID, response: Response,
                                   user: TokenData = Depends(get_current_user)) -> EventPage:
    await require_owner(sid, user)
    operations = await read_campaign_operations(sid, user.user_id, cid)
    response.headers['Cache-Control'] = 'no-store'
    return campaign_event_page(sid, cid, operations, 0, MAX_EVENTS)


MAX_SAFE_COUNT = (1 << 53) - 1
Count = Annotated[int, Field(strict=True, ge=0, le=MAX_SAFE_COUNT)]
Provider = Literal['local', 'openrouter', 'groq', 'gemini']
MODEL_ID_PATTERN = r'^[A-Za-z0-9][A-Za-z0-9._:@/+\-]{0,199}$'
ModelID = Annotated[str, Field(pattern=MODEL_ID_PATTERN)]
ATTEMPT_ERRORS = frozenset({
    'timeout', 'client_timeout', 'provider_timeout', 'request_timeout', 'read_timeout', 'rate_limited',
    'no_key', 'no_candidates', 'model_output_truncated', 'empty_response', 'provider_request_failed',
    'local_model_request_failed', 'provider_model_mismatch', 'provider_response_incomplete',
    'provider_route_invalid',
})
ErrorOrigin = Literal['provider', 'model_output', 'budget', 'policy', 'configuration', 'application']


class AccountingAmounts(Strict):
    reserved_tokens: Count | None = None
    reported_tokens: Count | None = None
    reserved_cost_microusd: Count | None = None
    reported_cost_microusd: Count | None = None


class AccountingUsage(AccountingAmounts):
    calls: Count | None = None
    unknown_usage_calls: Count | None = None
    unknown_cost_calls: Count | None = None


class AccountingLimits(Strict):
    max_calls: Count
    max_tokens: Count
    max_cost_microusd: Count


class ModelSelection(Strict):
    provider: Provider
    model: ModelID | None


class AdmissionRemaining(Strict):
    calls: Count | None
    tokens: Count | None
    cost_microusd: Count | None


class Admission(Strict):
    state: Literal['blocked', 'undetermined']
    reasons: list[Literal['accounting_inconsistent', 'provider_overrun', 'unknown_usage',
                          'accounting_stopped', 'call_limit', 'token_reservation_floor', 'cost_reservation_floor',
                          'model_provider_sharing_denied', 'model_provider_sharing_unavailable',
                          'profile_model_sharing_denied', 'openrouter_required', 'model_not_configured']]
    configured_provider_prerequisites: list[Literal['model_tariff_missing', 'model_tariff_invalid']]
    remaining: AdmissionRemaining
    minimum_tokens: Count
    minimum_cost_microusd: Count | None


class ProviderCharge(Strict):
    cost: str


class ModelReconciliation(Strict):
    method: Literal['reserved', 'provider_receipt']
    estimated_tokens: Count | None = None
    estimated_cost_microusd: Count | None = None
    confirmed_tokens: Count | None = None
    confirmed_cost_microusd: Count | None = None
    provider_receipt: ProviderCharge | None = None


class ModelAttempt(AccountingAmounts):
    id: RecordID
    session_id: RecordID
    campaign_id: RecordID | None = None
    task_id: RecordID | None = None
    run_id: RecordID | None = None
    logical_request_id: RecordID | None = None
    provider: Provider | None = None
    model: ModelID | None = None
    provider_reported_model: ModelID | None = None
    timestamp: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    state: Literal['reserved', 'succeeded', 'failed', 'unknown']
    error_code: RecordID | None = None
    error_origin: ErrorOrigin | None = None
    input_tokens: Count | None = None
    output_tokens: Count | None = None
    attempt_index: Count | None = None
    timings: dict[str, int | float | None]
    provider_usage: ProviderCharge | None = None
    reconciliation: ModelReconciliation | None = None


class AccountingView(Strict):
    schema_version: Literal['aria.mission.accounting.v1'] = 'aria.mission.accounting.v1'
    session_id: RecordID
    limits: AccountingLimits
    configured_selection: ModelSelection
    budget_approved: bool = False
    admission: Admission
    usage: AccountingUsage
    attempts: list[ModelAttempt] = Field(max_length=MAX_ATTEMPTS)
    attempts_limit: Count
    omitted_attempts: Count


def public_counts(value: object, fields: Iterable[str]) -> dict[str, int | None]:
    data = value if isinstance(value, dict) else {}
    return {key: item if type(item := data.get(key)) is int and 0 <= item <= MAX_SAFE_COUNT else None
            for key in fields}


def recorded_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else None


def model_identifier(value: object) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(MODEL_ID_PATTERN, value) else None


def public_provider_charge(receipt: object) -> ProviderCharge | None:
    cost = receipt.get('cost') if isinstance(receipt, dict) else None
    if isinstance(cost, str) and len(cost) <= 64 and re.fullmatch(r'[0-9]+(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]{1,2})?', cost):
        return ProviderCharge(cost=cost)
    return None


def public_model_reconciliation(record: dict, attempt_id: str) -> ModelReconciliation | None:
    settlement = record.get('reconciliation')
    if (not isinstance(settlement, dict) or settlement.get('attempt_id') != attempt_id
            or record.get('state') not in ('succeeded', 'failed')):
        return None
    if settlement.get('basis') == RESERVED_SETTLEMENT_BASIS:
        estimates = {}
        for dimension in ('tokens', 'cost_microusd'):
            field = 'estimated_' + dimension
            # Older owner settlements stored their estimate as the settled amount.
            source = field if field in settlement else 'settled_' + dimension
            value = public_counts(settlement, (source,))[source]
            reserved = 'reserved_' + dimension
            if (record.get('reported_' + dimension) is None and value is not None
                    and value == public_counts(record, (reserved,))[reserved]):
                estimates[field] = value
        return ModelReconciliation(method='reserved', **estimates) if estimates else None
    if settlement.get('basis') == PROVIDER_SETTLEMENT_BASIS and record.get('provider') == 'openrouter':
        original, receipt = record.get('provider_usage'), settlement.get('provider_receipt')
        if (isinstance(original, dict) and isinstance(receipt, dict) and valid_generation_id(original.get('id'))
                and original['id'] == receipt.get('id')
                and receipt.get('model') == record.get('model')
                and original.get('model') in model_aliases(record.get('model'), record.get('tariff')
                                                           if isinstance(record.get('tariff'), dict) else None)):
            confirmed = public_counts(settlement, ('confirmed_tokens', 'confirmed_cost_microusd'))
            charge = public_provider_charge(receipt)
            receipt_counts = public_counts(receipt, ('total_tokens', 'cost_microusd'))
            if (charge is not None and all(value is not None for value in confirmed.values())
                    and confirmed['confirmed_tokens'] == receipt_counts['total_tokens']
                    and confirmed['confirmed_cost_microusd'] == receipt_counts['cost_microusd']):
                return ModelReconciliation(method='provider_receipt', provider_receipt=charge, **confirmed)
    return None


def public_model_attempt(sid: str, record: object) -> ModelAttempt | None:
    if not isinstance(record, dict) or record.get('session_id') != sid or not (key := identifier(record.get('id'))):
        return None
    provider, model, state, error = (record.get(field) for field in ('provider', 'model', 'state', 'error_code'))
    receipt = record.get('provider_usage')
    reported_model = model_identifier(receipt.get('model')) if provider == 'openrouter' and isinstance(receipt, dict) else None
    public_error = (error if isinstance(error, str)
                    and (error in ATTEMPT_ERRORS or re.fullmatch(r'http_[45][0-9]{2}', error)) else None)
    return ModelAttempt(id=key, session_id=sid,
        provider=provider if provider in ('local', 'openrouter', 'groq', 'gemini') else None,
        model=model_identifier(model), provider_reported_model=reported_model,
        state=state if state in ('reserved', 'succeeded', 'failed') else 'unknown', error_code=public_error,
        error_origin=failure_origin(public_error),
        timestamp=recorded_timestamp(record.get('timestamp')), finished_at=recorded_timestamp(record.get('finished_at')),
        timings=safe_timings(record.get('timings')),
        provider_usage=public_provider_charge(receipt) if provider == 'openrouter' else None,
        reconciliation=public_model_reconciliation(record, key),
        **{name: identifier(record.get(name)) for name in ('campaign_id', 'task_id', 'run_id', 'logical_request_id')},
        **public_counts(record, (*AccountingAmounts.model_fields, 'input_tokens', 'output_tokens', 'attempt_index')))


@router.get('/{sid}/accounting', response_model=AccountingView)
async def accounting_view(sid: RecordID, response: Response, user: TokenData = Depends(get_current_user)) -> AccountingView:
    """Use the existing accounting read and its owner check without exporting stored metadata."""
    try:
        data = await model_accounting.status(sid, user.user_id)
        if not isinstance(data['attempts'], list):
            raise HTTPException(503, 'Accounting records are unavailable')
        rows = data['attempts'][-MAX_ATTEMPTS:]
        attempts = [item for row in rows if (item := public_model_attempt(sid, row)) is not None]
        selection = data['configured_selection']
        view = AccountingView(session_id=sid, limits=public_counts(data['limits'], AccountingLimits.model_fields),
            configured_selection=ModelSelection(provider=selection['provider'], model=model_identifier(selection['model'])),
            budget_approved=bool(data.get('approved_at')),
            admission=data['admission'],
            # No ledger yet means nothing was ever reserved or reported (admission reads it the same way);
            # a partial or malformed ledger still shows unknown fields as null.
            usage=({field: 0 for field in USAGE_FIELDS} if data['usage'] in (None, {})
                   else public_counts(data['usage'], USAGE_FIELDS)), attempts=attempts,
            attempts_limit=data['attempts_limit'], omitted_attempts=len(rows) - len(attempts))
    except (ValidationError, TypeError, KeyError):
        raise HTTPException(503, 'Accounting records are unavailable') from None
    response.headers['Cache-Control'] = 'no-store'
    return view


class SavedSourceReview(Strict):
    parser_status: Literal['parsed', 'invalid_output', 'tool_failed', 'timeout',
                           'resource_exhausted', 'cancelled', 'unknown']
    unverified_observations: int = Field(ge=0, le=128)
    truncated: bool
    dynamic_python_evaluation_matches: int | None = Field(default=None, ge=0, le=128)


class ReceiptAttestation(Strict):
    request_sha256: Annotated[str, Field(pattern=r'^[a-f0-9]{64}$')]
    registry_sha256: Annotated[str, Field(pattern=r'^[a-f0-9]{64}$')]
    image_id: Annotated[str, Field(pattern=r'^sha256:[a-f0-9]{64}$')]


class Receipt(Strict):
    id: RecordID
    state: str
    created_at: datetime | None = None
    output_sha256: str | None = None
    stderr_sha256: str | None = None
    exit_code: int | None = None
    cancel_requested: bool = False
    capability: RecordID | None = None
    attested_declared_version: str | None = None
    attestation: ReceiptAttestation | None = None
    catalog_eligible: bool = False
    catalog_issue: str | None = None
    source_review: SavedSourceReview | None = None


class RecordedCommand(Strict):
    id: RecordID
    tool: str | None = None
    state: str
    timestamp: datetime
    duration_ms: int | None = None
    agent: RecordID | None = None
    http_status: int | None = None


class PendingReview(Strict):
    action_id: RecordID
    tool: RecordID | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None


AuthorizationEvent = Literal['proposal_registered', 'approval_recorded', 'rejection_recorded', 'authorization_consumed']
AUTHORIZATION_EVENTS: dict[str, AuthorizationEvent] = {
    'execution_authorization': 'proposal_registered',
    'execution_approved': 'approval_recorded',
    'execution_rejected': 'rejection_recorded',
    'execution_consumed': 'authorization_consumed',
}


class RecordedAuthorization(Strict):
    id: RecordID
    action_id: RecordID
    timestamp: AwareDatetime
    event: AuthorizationEvent
    decision: Literal['approve', 'modify', 'reject'] | None = None


class AuthorizationHistory(Strict):
    records: list[RecordedAuthorization]
    limit: int
    truncated: bool = False
    omitted: int = 0


class WebReplaySummary(Strict):
    records: Count
    pending_cancellations: Count
    unknown_outcomes: Count


class RecordedRun(Strict):
    id: RecordID
    state: RecordID
    updated_at: AwareDatetime
    goal: RecordID | None = None
    reason_code: RecordID | None = None
    campaign_id: RecordID | None = None
    steps_taken: Count | None = None
    successful_steps: Count | None = None
    max_steps: Count | None = None
    cancellation_confirmed: bool | None = None


class RunHistory(Strict):
    records: list[RecordedRun]
    limit: int
    truncated: bool
    omitted: int


class OperationHistory(Strict):
    receipts: list[Receipt] | None
    authorizations: AuthorizationHistory | None
    web_replays: WebReplaySummary | None
    run_history: RunHistory | None = None
    commands: list[RecordedCommand]
    pending: list[PendingReview]
    receipt_limit: int
    command_limit: int


async def web_replay_summary(sid: str, owner: str) -> dict[str, int]:
    """Read stored states only; never contact the connector or expose captures."""
    query = (select(WebAction.state, func.count()).join(PentestSession, PentestSession.id == WebAction.session_id)
             .where(PentestSession.id == sid, PentestSession.user_id == owner, WebAction.requester_id == owner)
             .group_by(WebAction.state))
    async with async_session() as db:
        rows = (await db.execute(query)).all()
    known = {'pending', 'approved', 'claimed', 'completed', 'failed', 'unknown',
             'cancel_requested', 'cancelled_after_dispatch', 'rejected', 'cancelled'}
    return {'records': sum(count for _, count in rows),
            'pending_cancellations': sum(count for state, count in rows if state == 'cancel_requested'),
            'unknown_outcomes': sum(count for state, count in rows if state == 'unknown' or state not in known)}


async def recent_worker_receipts(sid: str, owner: str, limit: int) -> list[Receipt]:
    from memory.worker_jobs import bound_adapter_attestation, catalogable_receipt_hashes, saved_source_review

    query = select(DecisionLog.created_at, DecisionLog.metadata_).where(DecisionLog.session_id == sid,
        DecisionLog.user_id == owner, DecisionLog.decision_type == 'worker_job').order_by(
        DecisionLog.created_at.desc(), DecisionLog.id.desc()).limit(limit)
    async with async_session() as db:
        rows = (await db.execute(query)).all()
    receipts = []
    for created, record in rows:
        if not isinstance(record, dict) or not identifier(record.get('job_id')):
            continue
        digest = record.get('output_hash')
        state = identifier(record.get('state'))
        capability = identifier(record.get('adapter_capability'))
        issue = None
        try:
            eligible = bool(catalogable_receipt_hashes(record))
        except ValueError as error:
            eligible = False
            issue = str(error)
        stderr = record.get('stderr_hash')
        attestation = bound_adapter_attestation(record) if eligible and capability else None
        receipts.append(Receipt(id=record['job_id'], state=state if state in STATES else 'unknown',
            created_at=as_utc(created) if created else None,
            output_sha256=digest if isinstance(digest, str) and re.fullmatch(r'[a-f0-9]{64}', digest) else None,
            stderr_sha256=stderr if isinstance(stderr, str) and re.fullmatch(r'[a-f0-9]{64}', stderr) else None,
            exit_code=record.get('exit_code') if type(record.get('exit_code')) is int else None,
            cancel_requested=record.get('cancel_requested') is True, capability=capability,
            attested_declared_version=attestation['declared_tool_version'] if attestation else None,
            attestation=ReceiptAttestation(**{name: attestation[name] for name in ReceiptAttestation.model_fields})
                if attestation else None,
            catalog_eligible=eligible, catalog_issue=issue,
            source_review=saved_source_review(record) if eligible else None))
    return receipts


async def recent_authorizations(sid: str, owner: str, limit: int) -> AuthorizationHistory:
    """Project only identifiers and recorded dispositions from the durable journal."""
    action_ref = DecisionLog.metadata_['action_id'].as_string().label('action_id')
    query = (select(DecisionLog.id, DecisionLog.created_at, DecisionLog.decision_type,
                    action_ref, DecisionLog.human_decision)
             .join(PentestSession, PentestSession.id == DecisionLog.session_id)
             .where(PentestSession.id == sid, PentestSession.user_id == owner,
                    DecisionLog.decision_type.in_(tuple(AUTHORIZATION_EVENTS)))
             .order_by(DecisionLog.created_at.desc().nulls_last(), DecisionLog.id.desc()).limit(limit + 1))
    async with async_session() as db:
        rows = (await db.execute(query)).all()
    records = []
    omitted = 0
    for row_id, timestamp, kind, reference, recorded in rows[:limit]:
        action_id = row_id if kind == 'execution_authorization' else reference
        if not identifier(row_id) or not identifier(action_id) or not isinstance(timestamp, datetime):
            omitted += 1
            continue
        decision = None
        if kind == 'execution_approved' and recorded in ('approve', 'modify'):
            decision = recorded
        if kind == 'execution_rejected' and recorded == 'reject':
            decision = recorded
        records.append(RecordedAuthorization(id=row_id, action_id=action_id, timestamp=as_utc(timestamp),
            event=AUTHORIZATION_EVENTS[kind], decision=decision))
    return AuthorizationHistory(records=records, limit=limit, truncated=len(rows) > limit, omitted=omitted)


async def recent_runs(sid: str, owner: str, limit: int) -> RunHistory:
    """Select checkpoint metadata without loading commands, objectives or provider data."""
    count_fields = ('steps_taken', 'successful_steps', 'max_steps')
    snapshot_fields = ('goal', 'reason_code', 'campaign_id', 'cancellation_confirmed', *count_fields)
    query = (select(AutonomousRun.id, AutonomousRun.state, AutonomousRun.updated_at,
                    *(AutonomousRun.snapshot[key].as_json().label(key) for key in snapshot_fields))
             .join(PentestSession, PentestSession.id == AutonomousRun.session_id)
             .where(PentestSession.id == sid, PentestSession.user_id == owner)
             .order_by(AutonomousRun.updated_at.desc(), AutonomousRun.id.desc()).limit(limit + 1))
    async with async_session() as db:
        rows = (await db.execute(query)).mappings().all()
    records = []
    omitted = 0
    public_goals = SUPPORTED_GOALS.union(GOAL_TYPE_MAP.values())
    for row in rows[:limit]:
        if not identifier(row['id']) or not isinstance(row['updated_at'], datetime):
            omitted += 1
            continue
        goal = identifier(row['goal'])
        confirmed = row['cancellation_confirmed']
        records.append(RecordedRun(id=row['id'], state=identifier(row['state']) or 'unknown',
            updated_at=as_utc(row['updated_at']), goal=goal if goal in public_goals else None,
            reason_code=identifier(row['reason_code']), campaign_id=identifier(row['campaign_id']),
            cancellation_confirmed=confirmed if type(confirmed) is bool else None,
            **public_counts(dict(row), count_fields)))
    return RunHistory(records=records, limit=limit, truncated=len(rows) > limit, omitted=omitted)


@router.get('/{sid}/operations', response_model=OperationHistory)
async def operation_history(sid: RecordID, response: Response,
                            user: TokenData = Depends(get_current_user)) -> OperationHistory:
    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    receipts, authorizations, replays, run_history = await asyncio.gather(
        asyncio.wait_for(recent_worker_receipts(sid, user.user_id, 100), timeout=4),
        asyncio.wait_for(recent_authorizations(sid, user.user_id, 100), timeout=4),
        asyncio.wait_for(web_replay_summary(sid, user.user_id), timeout=4),
        asyncio.wait_for(recent_runs(sid, user.user_id, 50), timeout=4),
        return_exceptions=True)
    commands = []
    for entry in reversed(command_registry.get_history(sid)[-100:]):
        # The registry stores arbitrary stdout and arguments. Project only a known tool and HTTP status.
        tool = entry.command.split(maxsplit=1)[0] if entry.command.strip() else ''
        status = re.search(r'^HTTP/[12](?:\.\d)?\s+([1-5]\d{2})\b', entry.stdout[:8192], re.MULTILINE)
        commands.append(RecordedCommand(id=entry.cmd_hash, tool=tool if tool in {'curl', 'nmap'} else None,
            state=entry.status if entry.status in {'success', 'failed', 'running', 'killed'} else 'unknown',
            timestamp=datetime.fromtimestamp(entry.executed_at, timezone.utc), agent=identifier(entry.agent),
            duration_ms=entry.execution_time_ms if type(entry.execution_time_ms) is int and entry.execution_time_ms > 0 else None,
            http_status=int(status[1]) if status else None))
    pending = []
    for item in autonomous_engine.get_pending_approvals(sid)[:100]:
        try:
            pending.append(PendingReview(action_id=item['action_id'], tool=identifier(item.get('tool')),
                created_at=item.get('created_at'), expires_at=item.get('expires_at')))
        except (ValidationError, KeyError):
            continue
    return OperationHistory(receipts=receipts if isinstance(receipts, list) else None,
        web_replays=replays if isinstance(replays, dict) else None,
        run_history=run_history if isinstance(run_history, RunHistory) else None,
        authorizations=authorizations if isinstance(authorizations, AuthorizationHistory) else None,
        commands=commands, pending=pending, receipt_limit=100, command_limit=100)


class RegisteredAgent(Strict):
    id: RecordID
    role: str
    registration: Literal['team_specialist', 'internal', 'review_only', 'unavailable']


class AgentInventory(Strict):
    agents: list[RegisteredAgent]


@router.get('/agents', response_model=AgentInventory)
async def agents(user: TokenData = Depends(get_current_user)) -> AgentInventory:
    from agents.attack_planner_agent import attack_planner_agent
    from agents.coding_agent import coding_agent
    from agents.coordinator_agent import coordinator_agent
    from agents.orchestrator_agent import orchestrator_agent
    from agents.post_exploitation_agent import post_exploitation_agent

    specialists = [RegisteredAgent(id=key, role=agent.agent_role, registration='team_specialist')
                   for key, agent in team_coordinator.specialists().items()]
    internal = [RegisteredAgent(id=agent.agent_name, role=agent.agent_role, registration='internal')
                for agent in (attack_planner_agent, coordinator_agent, orchestrator_agent)]
    return AgentInventory(agents=[*specialists, *internal,
        RegisteredAgent(id=coding_agent.agent_name, role=coding_agent.agent_role, registration='review_only'),
        RegisteredAgent(id=post_exploitation_agent.agent_name, role='Post-access execution unavailable', registration='unavailable')])


class Service(Strict):
    port: Annotated[int, Field(ge=1, le=65535)]
    service: str | None = None
    version: str | None = None


class Host(Strict):
    ip: RecordID
    hostname: RecordID | None = None
    ports: list[Service]


class Topology(Strict):
    hosts: list[Host]
    truncated: bool


@router.get('/{sid}/topology', response_model=Topology)
async def topology(sid: RecordID, response: Response,
                   user: TokenData = Depends(get_current_user)) -> Topology:
    from memory.attack_knowledge_base import attack_kb
    from security.redaction import deployment_secrets, redact

    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    detail = attack_kb.get_all_hosts(sid)
    secrets = deployment_secrets()
    hosts = []
    truncated = len(detail) > 100
    for host in detail[:100]:
        if not identifier(host.ip):
            continue
        ports = [Service(port=port, service=identifier(entry.get('service')),
            version=redact(entry['version'], secrets)[:160] if isinstance(entry.get('version'), str) else None)
            for port, entry in host.ports.items() if type(port) is int and 0 < port <= 65535 and entry.get('state') == 'open']
        truncated = truncated or len(ports) > 100
        hosts.append(Host(ip=host.ip, hostname=identifier(host.hostname), ports=ports[:100]))
    return Topology(hosts=hosts, truncated=truncated)


@router.get('/{sid}/traffic')
async def traffic(sid: RecordID, response: Response, before: RecordID | None = Query(None),
                  limit: int = Query(50, ge=1, le=100),
                  user: TokenData = Depends(get_current_user)) -> dict:
    from memory.traffic_observations import retained_traffic

    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    return await retained_traffic(sid, user.user_id, before, limit)


@router.get('/{sid}/traffic/captures/{capture_id}')
async def traffic_capture(sid: RecordID, capture_id: RecordID, response: Response,
                          user: TokenData = Depends(get_current_user)) -> dict:
    from memory.traffic_observations import retained_capture

    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    return await retained_capture(sid, user.user_id, capture_id)


@router.post('/{sid}/traffic/import-har')
async def import_traffic_har(sid: RecordID, request: Request, response: Response,
                             include_bodies: bool = False, user: TokenData = Depends(get_current_user)) -> dict:
    from memory.traffic_observations import retain_har
    from security.har import MAX_HAR_BYTES

    await require_owner(sid, user)
    media = request.headers.get('content-type', '').split(';', 1)[0].strip().lower()
    if media not in ('application/har+json', 'application/json'):
        raise HTTPException(415, 'Expected a UTF-8 HTTP archive')
    length = request.headers.get('content-length')
    if length is not None:
        if not re.fullmatch(r'[0-9]{1,16}', length):
            raise HTTPException(400, 'Invalid HTTP archive length')
        if int(length) > MAX_HAR_BYTES:
            raise HTTPException(413, 'HTTP archive file limit exceeded')
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_HAR_BYTES:
            raise HTTPException(413, 'HTTP archive file limit exceeded')
        body.extend(chunk)
    try:
        archive = json.loads(body.decode('utf-8-sig'))
    except (ValueError, RecursionError):
        raise HTTPException(422, 'The HTTP archive is not valid JSON') from None
    response.headers['Cache-Control'] = 'no-store'
    return await retain_har(sid, user.user_id, archive, include_bodies)


@router.get('/{sid}/exploration/checkpoint')
async def saved_team_checkpoint(sid: RecordID, response: Response, sequence: int = Query(..., ge=1, le=2_147_483_647),
                                user: TokenData = Depends(get_current_user)) -> dict:
    from memory.knowledge_history import exploration_checkpoint

    await require_owner(sid, user)
    response.headers['Cache-Control'] = 'no-store'
    return await exploration_checkpoint(sid, user.user_id, sequence)
