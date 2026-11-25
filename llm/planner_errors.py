"""Stable public diagnostics; never expose raw provider responses or credentials."""
MESSAGES = {
    'no_keys': 'No model key configured. Add a provider key or configure local-only routing.',
    'model_not_configured': 'Set LOCAL_LLM_MODEL to an installed local model.',
    'local_model_unavailable': 'Local model is unavailable or not installed. Check the local server and model name.',
    'model_tariff_missing': 'Configure an engagement tariff for the selected provider and model.',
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
    'rate_limited': 'The model provider returned HTTP 429. The review produced no result.',
    'saved_review_privacy_rejected': 'The saved review failed its data-sharing checks. Check the assigned evidence and its redaction.',
    'model_output_truncated': 'Model output reached its token limit before completion; no proposal was accepted.',
    'malformed_model_output': 'Model returned an invalid or incomplete structured response; no proposal was accepted.',
}


def public_error(code):
    return MESSAGES.get(code, 'Model provider failed; check provider availability and configuration.') if isinstance(code, str) else 'Model provider returned an invalid error code.'


def budget_error(exc):
    detail = exc.detail
    code = detail.get('code') if isinstance(detail, dict) else None
    return code if isinstance(code, str) and code in MESSAGES else 'model_budget_denied'
