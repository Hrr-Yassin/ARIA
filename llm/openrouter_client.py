"""
PentestAI v8 — OpenRouter Client
"""
from datetime import timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING, localcontext
from email.utils import format_datetime, parsedate_to_datetime
import re
import time

import httpx
from fastapi import HTTPException

from config.settings import settings
from llm.base_llm import BaseLLMClient, usage_metrics, response_schema, output_limit
from llm.mission_understanding import mission_extraction
from llm.openrouter_routing import model_aliases, provider_preferences
from llm.request_metrics import RequestMetrics, token_components
from llm.saved_review_privacy import prepared_review, saved_review


def provider_receipt(data: dict) -> dict:
    """Retain only accounting fields, never prompts, headers or key metadata."""
    usage = data.get('usage')
    usage = usage if isinstance(usage, dict) else {}
    receipt = {}
    for key in ('prompt_tokens', 'completion_tokens', 'total_tokens'):
        value = usage.get(key)
        if type(value) is int and value >= 0:
            receipt[key] = value
    for key in ('id', 'model', 'provider'):
        value = data.get(key)
        if isinstance(value, str) and len(value) <= 200:
            receipt[key] = value
    choices = data.get('choices')
    reason = (choices[0].get('finish_reason') if isinstance(choices, list)
              and choices and isinstance(choices[0], dict) else None)
    if reason in {'stop', 'length', 'content_filter', 'error', 'tool_calls'}:
        receipt['finish_reason'] = reason
    details = usage.get('cost_details')
    details = details if isinstance(details, dict) else {}
    costs = {'cost': usage.get('cost'), **{
        key: details.get(key) for key in (
            'upstream_inference_cost', 'upstream_inference_prompt_cost',
            'upstream_inference_completions_cost')}}
    for key, value in costs.items():
        try:
            amount = Decimal(str(value))
            if amount.is_finite() and amount >= 0:
                receipt[key] = str(amount)
        except (ValueError, InvalidOperation):
            pass
    prompt_details = usage.get('prompt_tokens_details')
    cached = prompt_details.get('cached_tokens') if isinstance(prompt_details, dict) else None
    if type(cached) is int and cached >= 0:
        receipt['cached_tokens'] = cached
    return receipt


def rate_limit_diagnostics(response) -> dict:
    """Sanitized, bounded facts from a 429 so the cause can be distinguished later.

    Retains fixed reason codes and parsed retry metadata. Provider-supplied text can
    contain request data and must not be persisted.
    """
    def numeric(value):
        return value if isinstance(value, str) and re.fullmatch(r'[0-9]{1,16}', value) else None

    def retry_after(value):
        seconds = numeric(value)
        if seconds is not None:
            return seconds
        if not isinstance(value, str) or not re.fullmatch(
                r'[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT', value):
            return None
        try:
            return format_datetime(parsedate_to_datetime(value).astimezone(timezone.utc), usegmt=True)
        except (TypeError, ValueError, OverflowError):
            return None

    headers = getattr(response, 'headers', {}) or {}
    out = {'http_status': getattr(response, 'status_code', None),
           'retry_after': retry_after(headers.get('retry-after')),
           'ratelimit': {name: value for name in
                         ('x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset')
                         if (value := numeric(headers.get(name))) is not None}}
    try:
        body = response.json()
    except Exception:  # noqa: BLE001 - diagnostics are best effort
        body = None
    error = body.get('error') if isinstance(body, dict) else None
    if isinstance(error, dict):
        code = error.get('code')
        if type(code) is int and 400 <= code <= 599:
            out['code'] = code
        metadata = error.get('metadata')
        source = metadata.get('limit_source') if isinstance(metadata, dict) else None
        if source in ('upstream_provider_shared_pool', 'openrouter_free_tier_per_minute', 'openrouter_free_tier_daily'):
            out['limit_source'] = source
        retry_seconds = metadata.get('retry_after_seconds') if isinstance(metadata, dict) else None
        if type(retry_seconds) is int and 0 <= retry_seconds <= 31_536_000:
            out['retry_after_seconds'] = retry_seconds
        message = error.get('message')
        if isinstance(message, str):
            message = message[:2000].lower()
            if 'insufficient credits' in message:
                out['reason_hint'] = 'insufficient_credits'
            elif 'rate limit' in message or 'rate-limit' in message:
                out['reason_hint'] = 'rate_limit'
    return out


def valid_generation_id(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r'gen-[A-Za-z0-9_-]{1,196}', value))


async def fetch_generation_usage(api_key: str, generation_id: str, model: str,
                                 aliases: frozenset[str] | None = None) -> dict:
    """Read precisely one OpenRouter generation on its original key. No content is exported.

    ``aliases`` are the identifiers OpenRouter may report for the requested model (see
    ``model_aliases``); the returned record always names the requested ``model``.
    """
    def unavailable(status: int | None = None) -> HTTPException:
        detail = {'code': 'model_provider_receipt_unavailable', 'message': 'OpenRouter usage could not be verified'}
        if status is not None:
            detail['provider_http_status'] = status
        return HTTPException(409, detail)

    if not valid_generation_id(generation_id):
        raise unavailable()
    try:
        async with httpx.AsyncClient(timeout=15, trust_env=False, follow_redirects=False) as client:
            response = await client.get('https://openrouter.ai/api/v1/generation', params={'id': generation_id},
                                        headers={'Authorization': f'Bearer {api_key}'})
        if response.status_code != 200:
            raise unavailable(response.status_code)
        data = response.json(parse_float=Decimal)['data']
        if data['id'] != generation_id or data['model'] not in (aliases or {model}) | {model}:
            raise unavailable()
        incoming, outgoing = data['native_tokens_prompt'], data['native_tokens_completion']
        cost = Decimal(str(data['total_cost']))
        if (type(incoming) is not int or type(outgoing) is not int
                or incoming < 0 or outgoing < 0 or incoming + outgoing > 2**53 - 1
                or not cost.is_finite() or not 0 <= cost <= Decimal(2**53 - 1) / 1_000_000):
            raise unavailable()
        with localcontext() as context:
            context.prec = max(context.prec, len(cost.as_tuple().digits) + 6)
            cost_microusd = int((cost * 1_000_000).to_integral_value(rounding=ROUND_CEILING))
        return {'id': generation_id, 'model': model, 'prompt_tokens': incoming, 'completion_tokens': outgoing,
                'total_tokens': incoming + outgoing, 'cost': str(cost), 'cost_microusd': cost_microusd}
    except (httpx.HTTPError, KeyError, InvalidOperation, TypeError, ValueError, RecursionError):
        raise unavailable() from None


class OpenRouterClient(BaseLLMClient):

    def __init__(self, api_key: str = "", model: str = "deepseek/deepseek-v4-flash", temperature: float = 0.1):
        super().__init__(api_key, model, temperature)
        self.provider_name = "OpenRouter"
        self.base_url = "https://openrouter.ai/api/v1/chat/completions"

    async def query(self, prompt: str, system: str = "") -> dict:
        timing = RequestMetrics()
        metrics = {**usage_metrics({}), **token_components({})}
        if not self.api_key:
            return timing.finish({"success": False, "content": "", "error": "no_key", **metrics})

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload = {"model": self.model, "messages": messages,
                   "temperature": self.temperature, "max_tokens": min(settings.OPENROUTER_MAX_OUTPUT_TOKENS, output_limit(settings.OPENROUTER_MAX_OUTPUT_TOKENS)),
                   "provider": {"allow_fallbacks": False, "require_parameters": True}}
        tariff = getattr(self, 'tariff', None)
        if tariff:
            try:
                # Only the approved endpoints, in their approved order, at or below the quote ceilings.
                payload['provider'] = provider_preferences(tariff)
            except (ValueError, TypeError, KeyError, OverflowError):
                return timing.finish({'success': False, 'content': '', 'error': 'provider_route_invalid', **metrics})
        accepted_models = model_aliases(self.model, tariff if isinstance(tariff, dict) else None)
        extraction = mission_extraction.get()
        schema = response_schema.get()
        if schema:
            payload['response_format'] = {'type': 'json_schema', 'json_schema': {
                'name': 'aria_mission_context' if extraction else 'aria_plan', 'strict': True, 'schema': schema}}
        request_body = {'json': payload}
        if extraction:
            try:
                payload['provider'].update(data_collection='deny', zdr=True)
                request_body = {'content': extraction.wire_body(
                    payload, url=self.base_url, model=self.model, tariff=tariff)}
            except (ValueError, TypeError, KeyError, OverflowError):
                return timing.finish({'success': False, 'content': '',
                                      'error': 'mission_excerpt_rejected', **metrics})
        elif saved_review.get():
            prepared = prepared_review.get()
            try:
                if prepared is None:
                    raise ValueError('Missing saved-review preflight')
                request_body = {'content': prepared.wire_body(
                    payload, url=self.base_url, model=self.model, tariff=tariff)}
            except (ValueError, TypeError, KeyError, OverflowError):
                return timing.finish({'success': False, 'content': '',
                                      'error': 'saved_review_privacy_rejected', **metrics})
        timing.values['request_construction_ms'] = (time.monotonic_ns() - timing.started) / 1e6
        try:
            async with httpx.AsyncClient(timeout=90.0, trust_env=False, follow_redirects=False) as client:
                r = await timing.post(client,
                    self.base_url,
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://pentestai.local",
                        "X-Title": "PentestAI v8",
                    },
                    **request_body,
                )
                with timing.phase('response_processing_ms'):
                    if r.status_code == 429:
                        result = {"success": False, "content": "", "error": "rate_limited",
                                  "provider_error": rate_limit_diagnostics(r)}
                    else:
                        r.raise_for_status()
                        data = r.json()
                        if not isinstance(data, dict):
                            raise ValueError('Provider response must be an object')
                        usage = data.get('usage')
                        usage = usage if isinstance(usage, dict) else {}
                        # Retain known billable usage even if content/envelope is invalid.
                        metrics = {**usage_metrics(usage), **token_components(usage)}
                        metrics['provider_usage'] = provider_receipt(data)
                        reason = data['choices'][0].get('finish_reason')
                        if data.get('model') not in accepted_models or reason != 'stop':
                            error = ('provider_model_mismatch' if data.get('model') not in accepted_models else
                                     'model_output_truncated' if reason == 'length' else 'provider_response_incomplete')
                            result = {'success': False, 'content': '', 'error': error}
                        else:
                            content = data["choices"][0]["message"]["content"]
                            if not isinstance(content, str) or not content.strip():
                                raise ValueError('Empty provider content')
                            result = {"success": True, "content": content}
        except httpx.TimeoutException:
            result = {"success": False, "content": "", "error": "provider_timeout"}
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            result = {"success": False, "content": "", "error": f"http_{status}",
                      "provider_error": {"http_status": status}}
        except Exception:
            result = {"success": False, "content": "", "error": "provider_request_failed"}
        # Legacy latency remains the observed HTTP attempt, not the mission.
        return timing.finish({**result, **metrics,
            'latency_ms': timing.values['provider_attempt_ms']})
