"""Stable public diagnostics; never expose raw provider responses or credentials."""
import re

MESSAGES = {
    'no_keys': 'Add an active OpenRouter key in settings.',
    'model_not_configured': 'Select a concrete OpenRouter model.',
    'openrouter_required': 'ARIA uses OpenRouter. Set LLM_ROUTING=cloud for legacy inference and approve OpenRouter pricing.',
    'local_model_unavailable': 'Local model is unavailable or not installed. Check the local server and model name.',
    'model_tariff_missing': 'Configure an engagement tariff for the selected provider and model.',
    'model_tariff_invalid': 'The approved tariff for the selected provider and model is expired or invalid.',
    'model_budget_approval_required': 'Approve a model budget for this engagement before running a saved review.',
    'model_budget_exhausted': 'Engagement model budget is exhausted. Review its call, token and cost limits.',
    'model_accounting_inconsistent': 'Model accounting is stopped or inconsistent. Reconcile recorded attempts and unknown usage before requesting more work.',
    'task_model_budget_exhausted': 'Task model budget is exhausted. Review the task limits before requesting more work.',
    'task_not_running': 'Task was cancelled or superseded before the model request; no call was admitted.',
    'model_budget_denied': 'Model request denied by engagement authorization, data-sharing policy or budget.',
    'model_provider_sharing_denied': 'Application map policy denies sharing with the model provider.',
    'campaign_budget_exhausted': 'Campaign model budget is exhausted. Review its token and cost limits.',
    'campaign_budget_unavailable': 'Campaign budget cannot be verified; model calls were denied.',
    'campaign_not_running': 'Campaign is not running; model calls were denied.',
    'all_exhausted': 'No usable provider key remains. Check key status, quotas and provider availability.',
    'provider_authorization_or_storage_unavailable': 'Model authorization or accounting storage is unavailable.',
    'validation_budget_exhausted': 'Model validation budget is exhausted.',
    'local_model_request_failed': 'Local model request failed. Check server compatibility and availability.',
    'provider_timeout': 'Model provider timed out.',
    'rate_limited': ('OpenRouter rate-limited the request. The provider returned HTTP 429. '
                     'Check model accounting for an unsettled reservation before retrying.'),
    'saved_review_privacy_rejected': 'The saved review failed its data-sharing checks. Check the assigned evidence and its redaction.',
    'mission_excerpt_rejected': 'The shared excerpt failed its data-sharing checks. Remove sensitive material and try again.',
    'mission_analysis_stale': 'The mission analysis request changed or has an existing model reservation.',
    'mission_model_purpose_required': 'This mission permits only consented OpenRouter context extraction.',
    'model_output_truncated': 'Model output reached its token limit before completion; no proposal was accepted.',
    'malformed_model_output': 'Model returned an invalid or incomplete structured response; no proposal was accepted.',
}


def public_error(code):
    return MESSAGES.get(code, 'Model provider failed; check provider availability and configuration.') if isinstance(code, str) else 'Model provider returned an invalid error code.'


def budget_error(exc):
    detail = exc.detail
    code = detail.get('code') if isinstance(detail, dict) else None
    return code if isinstance(code, str) and code in MESSAGES else 'model_budget_denied'


# Who has to act on a failed model request. Provider failures happen at or beyond the provider;
# application failures mean ARIA built or handled the request wrongly; budget and policy failures are
# deliberate denials before any call; configuration failures need an owner setting.
ORIGINS = ('provider', 'model_output', 'budget', 'policy', 'configuration', 'application')
_ORIGIN = {
    'provider': {'rate_limited', 'provider_timeout', 'timeout', 'client_timeout', 'request_timeout', 'read_timeout',
                 'provider_request_failed', 'provider_response_incomplete', 'provider_model_mismatch', 'all_exhausted',
                 'empty_response', 'local_model_request_failed', 'local_model_unavailable', 'http_402'},
    'model_output': {'model_output_truncated', 'malformed_model_output', 'invalid_planner_output'},
    'budget': {'model_budget_exhausted', 'task_model_budget_exhausted', 'campaign_budget_exhausted',
               'validation_budget_exhausted', 'model_accounting_inconsistent', 'campaign_budget_unavailable',
               'model_budget_approval_required'},
    'policy': {'model_budget_denied', 'model_provider_sharing_denied', 'saved_review_privacy_rejected',
               'campaign_not_running', 'task_not_running', 'mission_excerpt_rejected', 'mission_analysis_stale',
               'mission_model_purpose_required'},
    'configuration': {'no_keys', 'no_key', 'no_candidates', 'model_not_configured', 'model_tariff_missing',
                      'model_tariff_invalid', 'openrouter_required', 'provider_route_invalid', 'http_401', 'http_403', 'http_404'},
    'application': {'provider_authorization_or_storage_unavailable'},
}
_BY_CODE = {code: origin for origin, codes in _ORIGIN.items() for code in codes}


def failure_origin(code) -> str | None:
    """Classify a stable error code; ``None`` for success or an unrecognized code."""
    if not isinstance(code, str) or not code:
        return None
    if code in _BY_CODE:
        return _BY_CODE[code]
    if re.fullmatch(r'http_5[0-9]{2}', code):
        return 'provider'
    if re.fullmatch(r'http_4[0-9]{2}', code):
        return 'application'      # a request the provider could not accept: serialization or contract fault
    return None
