"""The single authoritative explanation of what an engagement may do now, and why not.

Enforcement stays where it is: ``ExecutionAuthorization`` for execution (via
``engagement_profiles.check_capability``) and ``ModelAccounting`` for model calls. This
service evaluates the same rules through the same functions, so an explanation cannot
disagree with enforcement. Every unavailable operation carries structured reasons: a
stable code, the source of the rule, a message and the remedy.

Decisions per operation:
  allowed            policy permits it without a per-operation approval
  approval_required  policy permits it after the owner approves the exact command
  denied             engagement, profile, owner or program policy forbids it
  unavailable        policy would permit it, but the runtime cannot run it now
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

SCHEMA = 'aria.policy.effective.v1'
DECISIONS = ('allowed', 'approval_required', 'denied', 'unavailable')
SOURCES = ('engagement', 'profile', 'owner', 'program', 'worker', 'adapter', 'budget', 'provider', 'data_policy')

# code: (source, message, remedy)
REASONS: dict[str, tuple[str, str, str]] = {
    'engagement_inactive': ('engagement', 'The engagement is not active.', 'Open an active engagement.'),
    'worker_execution_fenced': ('engagement', 'Worker execution is fenced after an unresolved job.',
                                'Reconcile the fenced worker jobs in Operations before running anything else.'),
    'missing_scope': ('engagement', 'No authorized asset is declared.', 'Declare targets in the authorization profile.'),
    'profile_rate_limited': ('profile', 'The hourly operation limit of the profile is reached.',
                             'Wait for the hourly window to free capacity, or raise the limit within the intensity ceiling.'),
    'program_policy': ('program', 'Typed multi-request tools are unavailable under a program policy.',
                       'Use single-request HTTP checks within the active program policy.'),
    'bug_bounty_mode': ('program', 'Typed multi-request tools are unavailable in Bug Bounty mode.',
                        'Use single-request HTTP checks within the program scope.'),
    'program_policy_mismatch': ('program', 'Bug Bounty execution needs the active, reviewed program snapshot named by the profile.',
                                'Review and activate the program policy, then save the profile again.'),
    'profile_required': ('profile', 'No authorization profile is configured: all execution is denied.',
                         'Configure an authorization profile for this engagement.'),
    'profile_invalid': ('profile', 'The stored authorization profile failed validation.', 'Save the profile again from the editor.'),
    'capability_prohibited': ('profile', 'The profile prohibits this capability.', 'Edit the profile if the authorization allows it.'),
    'capability_not_permitted': ('profile', 'The profile does not permit this capability.',
                                 'Add it to the permitted capabilities if the authorization allows it.'),
    'intensity_exceeded': ('profile', 'The capability exceeds the testing intensity of the profile.',
                           'Choose a higher intensity (aggressive only for isolated Lab and CTF profiles).'),
    'outside_validity': ('profile', 'The authorization is not valid at this time.', 'Renew the validity window in the profile.'),
    'outside_schedule': ('profile', 'Execution is outside the profile schedule.', 'Wait for the next scheduled window or edit the schedule.'),
    'blocked_by_owner': ('owner', 'The owner blocked this capability for this engagement.', 'Owner blocks are permanent for this engagement.'),
    'approval_required': ('profile', 'Runs only after you approve the exact command.', 'Approve the proposal in Operations.'),
    'worker_not_configured': ('worker', 'No isolated worker is configured.', 'Configure KALI_AGENT_URL for the deployment.'),
    'worker_unreachable': ('worker', 'The isolated worker did not answer its capability probe.', 'Check the worker service.'),
    'worker_capability_unavailable': ('worker', 'The worker does not advertise this adapter.',
                                      'Install the reviewed image and enable the capability on the worker.'),
    'not_runtime_validated': ('adapter', 'The adapter has no verified runtime receipt.',
                              'Validate the adapter in the lab before relying on it.'),
    'worker_contract_mismatch': ('worker', 'The worker runs a different adapter contract revision.', 'Deploy matching API and worker revisions.'),
    'worker_contract_unconfirmed': ('worker', 'The worker did not report its adapter contract revision.', 'Upgrade the worker.'),
    'version_unpinned': ('adapter', 'The worker did not pin the tool version.', 'Pin the reviewed version on the worker.'),
    'version_drift': ('adapter', 'The worker reports a different tool version than the validated one.', 'Revalidate or reinstall the pinned version.'),
    'image_unpinned': ('adapter', 'The worker did not report an immutable image identity.', 'Pin the reviewed image digest.'),
    'image_drift': ('adapter', 'The worker image differs from the validated image.', 'Revalidate or reinstall the pinned image.'),
    'not_permitted_by_profile': ('profile', 'The profile does not permit this capability.', 'Edit the profile if the authorization allows it.'),
    'last_execution_failed': ('adapter', 'The latest run of this adapter failed.', 'Inspect the receipt before retrying with a new approval.'),
    # Model calls
    'accounting_unavailable': ('budget', 'The model accounting ledger could not be read; calls are treated as denied.',
                               'Retry; if it persists, check the database.'),
    'model_tariff_missing': ('budget', 'The configured model has no approved tariff.', 'Refresh the provider quote and approve it.'),
    'model_tariff_invalid': ('budget', 'The approved provider quote expired or no longer matches.', 'Refresh the provider quote.'),
    'unknown_usage': ('budget', 'A provider attempt ended without usage; accounting stopped all later calls.',
                      'Reconcile the attempt (provider receipt or an owner estimate), then resume accounting.'),
    'accounting_inconsistent': ('budget', 'Accounting records are inconsistent; calls are denied.', 'Reconcile the accounting records.'),
    'provider_overrun': ('budget', 'The provider reported more usage than reserved; accounting stopped.', 'Review the attempt and resume.'),
    'accounting_stopped': ('budget', 'Accounting is stopped.', 'Review the stop reason and resume accounting.'),
    'call_limit': ('budget', 'The call limit of the model budget is exhausted.', 'Approve a larger budget.'),
    'token_reservation_floor': ('budget', 'Token headroom is below the minimum reservation.', 'Approve more tokens.'),
    'cost_reservation_floor': ('budget', 'Cost headroom is below the minimum reservation.', 'Approve a larger cost limit.'),
    'profile_model_sharing_denied': ('profile', 'The profile does not share engagement data with model providers.',
                                     'Set model sharing to redacted metadata if the authorization allows it.'),
    'model_provider_sharing_denied': ('data_policy', 'The application data policy denies provider sharing.',
                                      'Change the application data policy if appropriate.'),
    'model_provider_sharing_unavailable': ('data_policy', 'The saved application data policy is unavailable.',
                                           'Save the application data policy again.'),
}


def reason(code: str) -> dict[str, str]:
    source, message, remedy = REASONS.get(code, ('engagement', code.replace('_', ' ').capitalize() + '.', 'Inspect the engagement.'))
    return {'code': code, 'source': source, 'message': message, 'remedy': remedy}


def engagement_blockers(scope: dict[str, Any], metadata: dict[str, Any], state: str,
                        attack_mode: str | None = None) -> list[str]:
    """Blockers that apply to every execution of this engagement (shared with tool restrictions)."""
    blockers = []
    if state != 'active':
        blockers.append('engagement_inactive')
    if isinstance(metadata, dict) and metadata.get('worker_blocked'):
        blockers.append('worker_execution_fenced')
    if 'program_policy' in scope:
        blockers.append('program_policy')
    elif attack_mode == 'bug_bounty' or scope.get('mode') == 'bug_bounty':
        blockers.append('bug_bounty_mode')
    if not isinstance(scope.get('targets'), list) or not scope['targets']:
        blockers.append('missing_scope')
    return blockers


_TYPED_ONLY = {'program_policy', 'bug_bounty_mode'}       # single-request HTTP stays available under a program


def _catalog() -> list[dict[str, Any]]:
    from memory.engagement_profiles import _LEGACY_TOOLS, operation_class
    from orchestrator.execution_policy import RISK
    from security_tools.adapters import ADAPTERS
    entries = [{'capability': a.capability, 'tool': a.name, 'typed': True, 'risk': a.risk, 'role': a.role,
                'class': operation_class(a.capability, a.risk)} for a in ADAPTERS.values()]
    entries += [{'capability': tool, 'tool': tool, 'typed': False, 'risk': RISK.get(tool, 'orange'), 'role': None,
                 'class': operation_class(tool, RISK.get(tool, 'orange'))} for tool in sorted(_LEGACY_TOOLS)]
    return entries


def capability_decisions(scope: dict[str, Any], blockers: Iterable[str], readiness: dict[str, Any] | None,
                         *, rate_limited: bool = False, now: datetime | None = None) -> list[dict[str, Any]]:
    from memory.engagement_profiles import ProfileDenied, check_capability, requires_approval, stored_profile
    now = now or datetime.now(timezone.utc)
    blockers = list(blockers)
    owner_blocked = scope.get('blocked_typed_capabilities') if isinstance(scope.get('blocked_typed_capabilities'), list) else []
    ready = {entry['capability']: entry for entry in (readiness or {}).get('capabilities', [])}
    worker = (readiness or {}).get('worker_status', 'not_configured')
    worker_tools = set((readiness or {}).get('worker_tools') or [])
    authenticated_http = bool((readiness or {}).get('worker_authenticated_http'))
    profile = stored_profile(scope)
    decisions = []
    for entry in _catalog():
        capability = entry['capability']
        denied = [code for code in blockers if entry['typed'] or code not in _TYPED_ONLY]
        if rate_limited:
            denied.append('profile_rate_limited')
        if capability in owner_blocked:
            denied.append('blocked_by_owner')
        try:
            check_capability(scope, capability, entry['risk'], now)
        except ProfileDenied as error:
            denied.append(error.code)
        runtime: list[str] = []
        if worker == 'not_configured':
            runtime.append('worker_not_configured')
        elif worker != 'online':
            runtime.append('worker_unreachable')
        elif not entry['typed']:
            # Dispatch accepts a legacy command only for an advertised tool (authenticated HTTP by its version).
            if not (authenticated_http if capability == 'aria-http' else capability in worker_tools):
                runtime.append('worker_capability_unavailable')
        else:
            state = ready.get(capability)
            if state is None or not state.get('selectable'):
                # Policy reasons are reported above; only runtime reasons explain unavailability.
                runtime += [code for code in (state or {}).get('reasons', ['worker_capability_unavailable'])
                            if code not in {'blocked_by_owner', 'not_permitted_by_profile'}]
                runtime = runtime or ['worker_capability_unavailable']
        approval = requires_approval(profile, entry['risk'])
        if denied:
            decision, codes = 'denied', list(dict.fromkeys(denied))
        elif runtime:
            decision, codes = 'unavailable', list(dict.fromkeys(runtime))
        elif approval:
            decision, codes = 'approval_required', ['approval_required']
        else:
            decision, codes = 'allowed', []
        decisions.append({**entry, 'decision': decision, 'requires_approval': approval,
                          'reasons': [reason(code) for code in codes]})
    return decisions


def model_decision(accounting: dict[str, Any] | None, state: str = 'active') -> dict[str, Any]:
    if state != 'active':
        return {'decision': 'denied', 'provider': None, 'model': None,
                'reasons': [reason('engagement_inactive')], 'subject_to_request_size': False}
    if not accounting:
        return {'decision': 'unavailable', 'provider': None, 'model': None,
                'reasons': [reason('accounting_unavailable')], 'subject_to_request_size': False}
    admission = accounting.get('admission') or {}
    codes = list(admission.get('reasons') or []) + list(admission.get('configured_provider_prerequisites') or [])
    selection = accounting.get('configured_selection') or {}
    return {'decision': 'denied' if codes else 'allowed', 'provider': selection.get('provider'),
            'model': selection.get('model'), 'reasons': [reason(code) for code in dict.fromkeys(codes)],
            'subject_to_request_size': not codes, 'admission_state': admission.get('state')}


def profile_fields(scope: dict[str, Any], metadata: dict[str, Any], accounting: dict[str, Any] | None,
                   dispatch_count: int | None, now: datetime) -> dict[str, Any]:
    """The nine controls every operating profile defines, as the backend enforces them."""
    from memory.engagement_profiles import INTENSITY, stored_profile, within_schedule
    profile = stored_profile(scope)
    required = bool(scope.get('profile_required'))
    state = 'profiled' if profile else 'profile_required' if required else 'legacy'
    valid_until = profile.get('valid_until') if profile else None
    expires_in = None
    if valid_until:
        try:
            expires_in = int((datetime.fromisoformat(valid_until) - now).total_seconds())
        except ValueError:
            expires_in = None
    level = INTENSITY.get(profile.get('intensity')) if profile else None
    approval = profile.get('approval') if profile else None
    from memory.engagement_profiles import requires_approval
    limits = (accounting or {}).get('limits') or {}
    usage = (accounting or {}).get('usage') or {}
    sharing = profile.get('model_sharing') if profile else None
    app_policy = ((accounting or {}).get('application_data_policy') or {})
    return {
        'state': state, 'kind': profile.get('kind') if profile else None, 'revision': profile.get('revision') if profile else None,
        'boundaries': {'targets': list(scope.get('targets') or []), 'exclusions': list(scope.get('exclusions') or []),
                       'ports': list(scope.get('ports') or []), 'schedule': profile.get('schedule', []) if profile else [],
                       'within_schedule': within_schedule(profile, now) if profile else None},
        'capabilities': {'permitted': profile.get('permitted_capabilities', []) if profile else None,
                         'prohibited': profile.get('prohibited_capabilities', []) if profile else None,
                         'blocked_by_owner': [item for item in scope.get('blocked_typed_capabilities') or [] if isinstance(item, str)]},
        'intensity': ({'level': profile['intensity'], 'label': level['label'], 'summary': level['summary'],
                       'max_class': level['max_class']} if profile and level else None),
        'approvals': {'level': approval, 'by_risk': {risk: requires_approval(profile, risk) for risk in ('green', 'orange', 'red')}},
        'limits': {'max_operations_per_hour': (profile.get('limits') or {}).get('max_operations_per_hour') if profile else None,
                   'max_timeout_seconds': (profile.get('limits') or {}).get('max_timeout_seconds') if profile else None,
                   'operations_last_hour': dispatch_count},
        'data_sharing': {'profile': sharing, 'application_policy': app_policy.get('provider_sharing'),
                         'effective': 'redacted_metadata' if sharing == 'redacted_metadata' and app_policy.get('provider_sharing')
                         in (None, 'redacted_metadata') else 'deny' if profile else 'application_policy_only',
                         'rule': 'The most restrictive of the profile and the application data policy applies.'},
        'budget': {'source': metadata.get('model_budget_source') or ('owner' if metadata.get('model_budget_approved_at') else 'session_default'),
                   'max_calls': limits.get('max_calls'), 'max_tokens': limits.get('max_tokens'),
                   'max_cost_microusd': limits.get('max_cost_microusd'),
                   'used_calls': usage.get('calls'), 'reserved_tokens': usage.get('reserved_tokens'),
                   'reserved_cost_microusd': usage.get('reserved_cost_microusd'),
                   'remaining': ((accounting or {}).get('admission') or {}).get('remaining')},
        'retention': {'days': profile.get('retention_days') if profile else None, 'enforced': False,
                      'note': 'Recorded for evidence handling; no automatic deletion runs.'},
        'expiration': {'valid_from': profile.get('valid_from') if profile else None, 'valid_until': valid_until,
                       'expires_in_seconds': expires_in, 'expired': expires_in is not None and expires_in < 0},
    }


def evaluate(scope: dict[str, Any], metadata: dict[str, Any], state: str, *, attack_mode: str | None = None,
             readiness: dict[str, Any] | None = None, accounting: dict[str, Any] | None = None,
             dispatch_count: int | None = None, now: datetime | None = None) -> dict[str, Any]:
    """Pure evaluation of the effective policy from stored records (no I/O)."""
    now = now or datetime.now(timezone.utc)
    scope = scope if isinstance(scope, dict) else {}
    metadata = metadata if isinstance(metadata, dict) else {}
    from memory.engagement_profiles import stored_profile
    blockers = engagement_blockers(scope, metadata, state, attack_mode)
    profile = stored_profile(scope)
    hourly = (profile.get('limits') or {}).get('max_operations_per_hour') if profile else None
    rate_limited = bool(hourly and dispatch_count is not None and dispatch_count >= hourly)
    operations = capability_decisions(scope, blockers, readiness, rate_limited=rate_limited, now=now)
    summary = {decision: sum(item['decision'] == decision for item in operations) for decision in DECISIONS}
    return {'schema': SCHEMA, 'evaluated_at': now.isoformat(), 'engagement_state': state,
            'engagement_blockers': [reason(code) for code in blockers],
            'profile': profile_fields(scope, metadata, accounting, dispatch_count, now),
            'operations': operations, 'summary': summary, 'model': model_decision(accounting, state),
            'worker_status': (readiness or {}).get('worker_status', 'not_configured'),
            'worker_jobs': (readiness or {}).get('worker_jobs'),
            'authority': 'Explanations evaluate the enforced rules; enforcement still happens at execution and admission.'}


async def effective_policy(sid: str, owner: str, *, readiness: dict[str, Any] | None = None,
                           now: datetime | None = None) -> dict[str, Any]:
    from llm.engagement_budget import model_accounting
    from memory.database_models import async_session
    from memory.execution_authorization import recent_dispatch_count
    from memory.program_policy import owned_engagement
    async with async_session() as db:
        session = await owned_engagement(db, sid, owner, read_only=True)
        scope = session.scope if isinstance(session.scope, dict) else {}
        metadata = session.metadata_ if isinstance(session.metadata_, dict) else {}
        state = session.status.value if session.status is not None else 'unknown'
        attack_mode = session.attack_mode
    accounting = None
    if state == 'active':
        try:
            accounting = await model_accounting.status(sid, owner)
        except Exception:        # an unreadable ledger is reported as unavailable, never as allowed
            accounting = None
    try:
        dispatch_count = await recent_dispatch_count(sid)
    except Exception:
        dispatch_count = None
    result = evaluate(scope, metadata, state, attack_mode=attack_mode, readiness=readiness,
                      accounting=accounting, dispatch_count=dispatch_count, now=now)
    result['session_id'] = sid
    return result
