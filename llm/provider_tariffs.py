"""Non-billable, owner-key authenticated OpenRouter tariff discovery.

Quotes are separate from spending approval. Only text endpoints advertising
structured outputs and no additional request charges are eligible.
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import re
import uuid

import httpx
from fastapi import HTTPException
from sqlalchemy import select

from config.settings import settings
from llm.openrouter_routing import canonical_slug
from memory.database_models import UserAPIKey

QUOTE_TTL = timedelta(hours=24)
MODEL_ID = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,127}')
STRUCTURED_PARAMETERS = {'response_format', 'structured_outputs'}
INTAKE_REASONING_DISABLED_MODEL = 'deepseek/deepseek-v4.1-flash-1017'


def valid_mission_model(value: object) -> bool:
    """Select a concrete model, without model routers or built-in search variants."""
    if not isinstance(value, str) or not MODEL_ID.fullmatch(value):
        return False
    vendor, model = value.split('/', 1)
    return (vendor != 'openrouter' and not model.endswith('-latest') and 'search' not in model.split('-')
            and not (vendor == 'perplexity' and model.startswith('sonar')))


def catalog_price(value: object) -> str | None:
    if not isinstance(value, (str, int)) or isinstance(value, bool) or len(str(value)) > 48:
        return None
    try:
        rate = Decimal(value)
        if rate.is_finite() and Decimal('0') <= rate <= Decimal('0.01') and rate.as_tuple().exponent >= -18:
            return format(rate * 1_000_000, 'f')
    except InvalidOperation:
        pass
    return None


def project_model_catalog(rows: object) -> list[dict]:
    """Return bounded account catalog metadata. An endpoint quote is still required."""
    if not isinstance(rows, list):
        raise ValueError('Invalid model catalog')
    counts: dict[str, int] = {}
    models = []
    for row in rows:
        if not isinstance(row, dict) or not valid_mission_model(model := row.get('id')):
            continue
        counts[model] = counts.get(model, 0) + 1
        fields = row.get('supported_parameters')
        parameters = {field for field in fields if isinstance(field, str)} if isinstance(fields, list) else set()
        architecture = row.get('architecture')
        architecture = architecture if isinstance(architecture, dict) else {}
        incoming = architecture.get('input_modalities')
        outgoing = architecture.get('output_modalities')
        text_model = isinstance(incoming, list) and 'text' in incoming and isinstance(outgoing, list) and 'text' in outgoing
        name = row.get('name')
        window = row.get('context_length')
        pricing = row.get('pricing')
        pricing = pricing if isinstance(pricing, dict) else {}
        models.append({
            'id': model, 'name': name if isinstance(name, str) and name.isprintable() and 0 < len(name) <= 160 else model,
            'context_length': window if type(window) is int and 0 < window <= 100_000_000 else None,
            'input_usd_per_million': catalog_price(pricing.get('prompt')),
            'output_usd_per_million': catalog_price(pricing.get('completion')),
            'capabilities': sorted(parameters & {'tools', 'reasoning', 'response_format', 'structured_outputs'}),
            'available': True, 'structured_outputs': text_model and STRUCTURED_PARAMETERS <= parameters,
        })
    return sorted((model for model in models if counts[model['id']] == 1), key=lambda model: model['id'])[:1000]


def tariff_error(message: str) -> HTTPException:
    return HTTPException(409, {'code': 'model_tariff_invalid', 'message': message})


def price(value) -> Decimal:
    try:
        result = Decimal(str(value))
        if not result.is_finite() or result <= 0:
            raise ValueError
        return result
    except (InvalidOperation, ValueError):
        raise tariff_error('Provider returned missing or invalid token prices') from None


def select_quote(model: str, catalog: list, endpoints: dict, *, route_size: int | None = None,
                 price_factor: float | str | None = None) -> dict:
    """Quote a ranked route of eligible endpoints priced within a bounded premium of the cheapest.

    A single cheapest endpoint is often a contended promotional route; pinning only it turns
    any upstream throttle into a failed call. The route keeps the cheapest endpoint first and
    adds the next cheapest whose input and output prices are both within ``price_factor`` of
    it. Ceilings (and the conservative accounting rate) cover every endpoint in the route.
    """
    matches = [item for item in catalog if item.get('id') == model]
    if len(matches) != 1 or endpoints.get('id') != model:
        raise tariff_error('Configured model is unavailable to this account')
    if not {'response_format', 'structured_outputs'} <= set(matches[0].get('supported_parameters', [])):
        raise tariff_error('Configured model does not advertise structured output support')
    eligible = []
    required_parameters = STRUCTURED_PARAMETERS | {'temperature', 'max_tokens'}
    if model == INTAKE_REASONING_DISABLED_MODEL:
        required_parameters.add('reasoning')
    for endpoint in endpoints.get('endpoints', []):
        if endpoint.get('status') != 0 or not endpoint.get('tag'):
            continue
        if not required_parameters <= set(endpoint.get('supported_parameters', [])):
            continue
        pricing = endpoint.get('pricing', {})
        try:
            incoming, outgoing = price(pricing.get('prompt')), price(pricing.get('completion'))
            # Cache reads cannot exceed the reserved input rate. Reject unknown
            # nonzero charges rather than silently excluding them from accounting.
            if any(Decimal(str(v)) != 0 for k, v in pricing.items()
                   if k not in {'prompt', 'completion', 'input_cache_read', 'discount'}):
                continue
            if Decimal(str(pricing.get('input_cache_read', 0))) > incoming:
                continue
        except (HTTPException, InvalidOperation, ValueError):
            continue
        if not isinstance(endpoint['tag'], str) or len(endpoint['tag']) > 200:
            continue
        eligible.append((incoming + outgoing, endpoint['tag'], incoming, outgoing))
    if not eligible:
        raise tariff_error('No priced structured-output endpoint is available')
    eligible = sorted(set(eligible))
    _, tag, incoming, outgoing = eligible[0]
    size = max(1, min(8, settings.OPENROUTER_ROUTE_ENDPOINTS if route_size is None else route_size))
    factor = Decimal(str(settings.OPENROUTER_ROUTE_PRICE_FACTOR if price_factor is None else price_factor))
    if not factor.is_finite() or not Decimal(1) <= factor <= Decimal(3):
        raise tariff_error('Route price factor must be between 1 and 3')
    seen, selected = set(), []
    for item in eligible:
        if item[1] not in seen and item[2] <= incoming * factor and item[3] <= outgoing * factor:
            seen.add(item[1])
            selected.append(item)
    selected = selected[:size]
    ceiling_in, ceiling_out = max(item[2] for item in selected), max(item[3] for item in selected)
    now = datetime.now(timezone.utc)
    quote = {'id': str(uuid.uuid4()), 'provider': 'openrouter', 'model': model,
             'endpoint': tag, 'endpoints': [item[1] for item in selected],
             'endpoint_prices': [{'endpoint': item[1], 'input_usd_per_million': str(item[2] * 1000000),
                                  'output_usd_per_million': str(item[3] * 1000000)} for item in selected],
             'route_price_factor': str(factor),
             'input_usd_per_million': str(ceiling_in * 1000000),
             'output_usd_per_million': str(ceiling_out * 1000000),
             'microusd_per_million': int((max(ceiling_in, ceiling_out) * 10**12).to_integral_value(rounding=ROUND_CEILING)),
             'retrieved_at': now.isoformat(), 'expires_at': (now + QUOTE_TTL).isoformat(),
             'source': 'https://openrouter.ai/api/v1/models/' + model + '/endpoints',
             'authenticated': True, 'structured_outputs': True}
    canonical = canonical_slug(model, matches[0])
    if canonical:
        quote['canonical_slug'] = canonical
    return quote


def checked_quote(metadata: dict, tariff) -> dict:
    quotes = metadata.get('model_tariffs')
    quote = quotes.get(tariff.model) if isinstance(quotes, dict) else None
    if (not isinstance(quote, dict) or not tariff.quote_id or quote.get('id') != tariff.quote_id
            or quote.get('provider') != tariff.provider or quote.get('model') != tariff.model):
        raise tariff_error('Refresh the authenticated tariff before approving this model')
    try:
        expiry = datetime.fromisoformat(quote['expires_at'])
        fresh = datetime.now(timezone.utc) < expiry <= datetime.now(timezone.utc) + QUOTE_TTL
    except (KeyError, ValueError, TypeError):
        fresh = False
    if not fresh:
        raise tariff_error('Tariff expired; refresh pricing and approve again')
    rate = quote.get('microusd_per_million')
    if type(rate) is not int or tariff.microusd_per_million != rate:
        raise tariff_error('Approved tariff must match the verified provider price')
    return quote


async def _openrouter_account_key(db, owner: str) -> str:
    from llm.pool_manager import pool_manager
    keys = (await db.execute(select(UserAPIKey).where(
        UserAPIKey.user_id == owner, UserAPIKey.provider == 'openrouter',
        UserAPIKey.is_active.is_(True)).order_by(UserAPIKey.created_at, UserAPIKey.id).limit(1))).scalars().all()
    if not keys:
        raise tariff_error('Add an active OpenRouter key first')
    return pool_manager.decrypt_key(keys[0].encrypted_key)


async def _account_data(client: httpx.AsyncClient, key: str, path: str):
    response = await client.get('https://openrouter.ai/api/v1/' + path,
                                headers={'Authorization': 'Bearer ' + key})
    response.raise_for_status()
    return response.json()['data']


async def fetch_model_catalog(db, owner: str) -> list[dict]:
    """List models the current OpenRouter account advertises, without a generation request."""
    try:
        key = await _openrouter_account_key(db, owner)
        async with httpx.AsyncClient(timeout=15, trust_env=False, follow_redirects=False) as client:
            await _account_data(client, key, 'key')
            rows = await _account_data(client, key, 'models/user')
        return project_model_catalog(rows)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, {'code': 'model_catalog_unavailable',
                                  'message': 'Could not read the authenticated OpenRouter catalog'}) from None


async def fetch_quote(db, owner: str, model: str) -> dict:
    try:
        key = await _openrouter_account_key(db, owner)
        async with httpx.AsyncClient(timeout=30, trust_env=False, follow_redirects=False) as client:
            await _account_data(client, key, 'key')  # Public catalogs alone do not prove authentication.
            catalog = await _account_data(client, key, 'models/user')
            endpoints = await _account_data(client, key, 'models/' + model + '/endpoints')
            return select_quote(model, catalog, endpoints)
    except HTTPException:
        raise
    except Exception:
        # Never propagate HTTP objects, headers, key metadata or provider bodies.
        raise tariff_error('OpenRouter authentication or pricing lookup failed; approval is blocked') from None
