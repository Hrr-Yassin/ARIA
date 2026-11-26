"""OpenRouter routing preferences derived only from an owner-approved quote.

A quote names a ranked set of structured-output endpoints whose prices are all at or
below the quote's ceilings. Requests may be served only by those endpoints, in that
order, and never above the ceilings (``max_price``). A single-endpoint quote (every
quote made before route sets existed) keeps the original ``only=[endpoint]`` shape.

The module has no I/O and no heavy imports so the saved-review privacy check can
verify a wire body against exactly the preferences the client builds.
"""
from __future__ import annotations

import re
from typing import Any

MAX_ROUTE = 8
_SLUG = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._:-]{0,127}$')


def route(tariff: dict[str, Any]) -> list[str]:
    """Approved endpoint tags in routing order; the primary endpoint comes first."""
    primary = tariff.get('endpoint')
    if not isinstance(primary, str) or not primary:
        raise ValueError('Approved quote has no endpoint')
    endpoints = tariff.get('endpoints')
    if endpoints is None:
        return [primary]
    if (not isinstance(endpoints, list) or not 1 <= len(endpoints) <= MAX_ROUTE
            or any(not isinstance(tag, str) or not tag or len(tag) > 200 for tag in endpoints)
            or len(set(endpoints)) != len(endpoints) or endpoints[0] != primary):
        raise ValueError('Approved route is malformed')
    return list(endpoints)


def provider_preferences(tariff: dict[str, Any]) -> dict[str, Any]:
    endpoints = route(tariff)
    preferences: dict[str, Any] = {
        'allow_fallbacks': False, 'require_parameters': True, 'only': endpoints,
        'max_price': {'prompt': float(tariff['input_usd_per_million']),
                      'completion': float(tariff['output_usd_per_million'])}}
    if len(endpoints) > 1:
        # Tried one at a time in this order; with fallbacks disabled no other public endpoint is used.
        preferences['order'] = list(endpoints)
    return preferences


def model_aliases(model: str, tariff: dict[str, Any] | None) -> frozenset[str]:
    """The requested slug plus the versioned canonical slug recorded in the approved quote.

    OpenRouter can identify the requested model by its dated canonical slug (for example
    ``deepseek/deepseek-v4-flash-20260423``). Only the slug taken from the authenticated
    catalog at quote time is accepted, and only in the same vendor namespace, so a
    different model is still rejected as a substitution.
    """
    names = {model}
    canonical = tariff.get('canonical_slug') if isinstance(tariff, dict) else None
    if (isinstance(canonical, str) and _SLUG.match(canonical) and isinstance(model, str) and '/' in model
            and tariff.get('model') == model and canonical.split('/', 1)[0] == model.split('/', 1)[0]):
        names.add(canonical)
    return frozenset(names)


def canonical_slug(model: str, entry: dict[str, Any]) -> str | None:
    canonical = entry.get('canonical_slug')
    if (isinstance(canonical, str) and canonical != model and _SLUG.match(canonical) and '/' in model
            and canonical.split('/', 1)[0] == model.split('/', 1)[0]):
        return canonical
    return None
