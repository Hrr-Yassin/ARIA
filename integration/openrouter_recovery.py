"""Guarded OpenRouter recovery: status, price quote and the prepared C08 settlement.

Every command signs in through ARIA's normal login and never prints credentials.

    python -m integration.openrouter_recovery status          # read-only
    python -m integration.openrouter_recovery quote-plan      # three free provider metadata reads
    python -m integration.openrouter_recovery quote-refresh   # ARIA's own refresh, only if the route is unchanged
    python -m integration.openrouter_recovery settle          # prints the exact owner action and changes nothing
    python -m integration.openrouter_recovery settle --owner-approval "<exact statement>"

Nothing here sends an inference request. The settlement runs at most once, only against the
exact ledger state it was prepared for, and records an estimate: C08's real usage and
billing stay unknown. The refreshed quote grants nothing until the owner approves limits
that name it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

import httpx

# The rehearsal points these at a disposable loopback instance; both must stay on this host.
BASE = os.environ.get('ARIA_RECOVERY_BASE', 'http://127.0.0.1:7000')
LOGIN = Path(os.environ.get('ARIA_RECOVERY_LOGIN', str(Path.home() / 'aria-secrets' / 'login.txt')))
SID = 'c5486358-599b-4c07-89f3-f590096a3c80'
MODEL, ROUTE = 'deepseek/deepseek-v4-flash', 'baidu/fp8'
C08 = {'attempt_id': '77e963a4-2ce9-4818-bdcf-8102e3615016', 'reserved_tokens': 10_797, 'reserved_cost_microusd': 315}
EXPECTED = {'calls': 3, 'reserved_tokens': 51_641, 'reserved_cost_microusd': 1_505, 'reported_tokens': 40_844,
            'reported_cost_microusd': 1_190, 'unknown_usage_calls': 3, 'unknown_cost_calls': 3}
STATEMENT = ('I approve settling C08 at its full reservation of 10,797 tokens and $0.000315. '
             'Actual OpenRouter usage and billing are unknown.')


class Refused(RuntimeError):
    """A fixed, reportable reason to stop without changing anything."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise Refused(reason)


async def sign_in(client: httpx.AsyncClient) -> None:
    fields = dict(line.split(': ', 1) for line in LOGIN.read_text().splitlines() if ': ' in line)
    require(fields.get('Username') == 'labadmin' and bool(fields.get('Password')), 'labadmin_credentials_unavailable')
    answer = await client.post('/api/login', json={'username': fields['Username'], 'password': fields['Password']})
    require(answer.status_code == 200, f'aria_login_http_{answer.status_code}')
    client.headers['Authorization'] = 'Bearer ' + answer.json()['token']


async def budget(client: httpx.AsyncClient) -> dict:
    answer = await client.get(f'/api/team/{SID}/model-budget')
    require(answer.status_code == 200, f'budget_http_{answer.status_code}')
    return answer.json()


def attempt_of(view: dict) -> dict:
    return next((item for item in view.get('attempts', []) if item.get('id') == C08['attempt_id']), {})


def describe(view: dict) -> dict:
    attempt = attempt_of(view)
    quote = (view.get('tariff_quotes') or {}).get(MODEL) or {}
    return {'admission': view['admission'], 'usage': {key: view['usage'].get(key) for key in (*EXPECTED, 'stopped', 'stop_reason')},
            'approved_tariffs': view['limits'].get('tariffs'), 'approved_at': view.get('approved_at'),
            'stored_quote': {key: quote.get(key) for key in ('id', 'endpoint', 'microusd_per_million', 'input_usd_per_million',
                                                             'output_usd_per_million', 'retrieved_at', 'expires_at')},
            'c08': {key: attempt.get(key) for key in ('id', 'state', 'error_code', 'reserved_tokens', 'reserved_cost_microusd',
                                                      'reported_tokens', 'reported_cost_microusd', 'reconciliation')}}


async def live_quote() -> dict:
    """What ARIA's refresh would choose now, and what the approved route costs. Reads metadata only."""
    from llm.pool_manager import pool_manager
    from llm.provider_tariffs import select_quote
    from memory.database_models import PentestSession, UserAPIKey, async_session, engine
    from sqlalchemy import select
    try:
        async with async_session() as db:
            session = await db.get(PentestSession, SID)
            require(session is not None, 'engagement_missing')
            keys = (await db.execute(select(UserAPIKey).where(
                UserAPIKey.user_id == session.user_id, UserAPIKey.provider == 'openrouter',
                UserAPIKey.is_active.is_(True)).order_by(UserAPIKey.created_at))).scalars().all()
        require(bool(keys), 'openrouter_key_unavailable')
        token = pool_manager.decrypt_key(keys[0].encrypted_key)  # the key ARIA's own refresh uses
    finally:
        await engine.dispose()
    async with httpx.AsyncClient(base_url='https://openrouter.ai/api/v1/', timeout=20, trust_env=False, follow_redirects=False,
                                 headers={'Authorization': 'Bearer ' + token}) as provider:
        data = []
        for path in ('key', 'models/user', f'models/{MODEL}/endpoints'):
            try:
                answer = await provider.get(path)
            except httpx.RequestError as exc:
                raise Refused(f'provider_metadata_{type(exc).__name__}') from None
            require(answer.status_code == 200, f'provider_metadata_http_{answer.status_code}')
            data.append(answer.json()['data'])
    key, catalog, endpoints = data
    fields = ('endpoint', 'input_usd_per_million', 'output_usd_per_million', 'microusd_per_million')
    cheapest = select_quote(MODEL, catalog, endpoints)
    pinned = {**endpoints, 'endpoints': [item for item in endpoints['endpoints'] if item.get('tag') == ROUTE]}
    try:
        approved = select_quote(MODEL, catalog, pinned)
    except Exception:  # noqa: BLE001 - the route may be gone, unpriced or without structured output.
        approved = None
    return {'refresh_would_store': {name: cheapest[name] for name in fields},
            'approved_route_now': {name: approved[name] for name in fields} if approved else None,
            'route_unchanged': cheapest['endpoint'] == ROUTE, 'active_openrouter_keys': len(keys),
            'key_limit_remaining_usd': key.get('limit_remaining'), 'eligible_endpoint_tags': sorted(
                {item.get('tag') for item in endpoints.get('endpoints', []) if item.get('tag')})}


def settlement_preconditions(view: dict, routes: dict) -> list[str]:
    """Everything that must be exactly as prepared; any difference stops the settlement."""
    problems, attempt, usage = [], attempt_of(view), view['usage']
    if f'/api/team/{{session_id}}/model-budget/reconcile' not in routes:
        problems.append('the running API does not expose the settlement route')
    if attempt.get('state') != 'failed' or attempt.get('reconciliation'):
        problems.append('C08 is not an unreconciled failed attempt')
    for key in ('reserved_tokens', 'reserved_cost_microusd'):
        if attempt.get(key) != C08[key]:
            problems.append(f'C08 {key} differs from the prepared value')
    if attempt.get('reported_tokens') is not None or attempt.get('reported_cost_microusd') is not None:
        problems.append('C08 now has reported usage; prefer the provider receipt')
    if usage.get('stopped') is not True or usage.get('stop_reason') != 'unknown_usage':
        problems.append('the engagement is not stopped for unknown usage')
    problems += [f'ledger {key} is {usage.get(key)}, prepared for {value}' for key, value in EXPECTED.items() if usage.get(key) != value]
    others = [item for item in view.get('attempts', []) if item.get('id') != C08['attempt_id']
              and (item.get('state') == 'reserved' or item.get('reported_cost_microusd') is None and not item.get('reconciliation'))]
    if others:
        problems.append('another attempt is still unresolved')
    return problems


async def main(arguments) -> dict:
    require(bool(re.fullmatch(r'http://127\.0\.0\.1:\d{2,5}', BASE)), 'the API must be the loopback instance')
    async with httpx.AsyncClient(base_url=BASE, timeout=20, trust_env=False, follow_redirects=False) as client:
        await sign_in(client)
        view = await budget(client)
        if arguments.command == 'status':
            return describe(view)
        if arguments.command == 'quote-plan':
            return {**await live_quote(), 'changed': False}
        if arguments.command == 'quote-refresh':
            plan = await live_quote()
            require(plan['route_unchanged'], 'the refresh would select another provider route; nothing was changed')
            answer = await client.post(f'/api/team/{SID}/model-tariff/refresh')
            require(answer.status_code == 200, f'refresh_http_{answer.status_code}')
            quote = answer.json()
            require(quote.get('endpoint') == ROUTE, 'the stored quote names another provider route; do not approve it')
            after = await budget(client)
            require(after['limits'] == view['limits'] and after['approved_at'] == view['approved_at']
                    and after['usage'] == view['usage'], 'the refresh changed approved limits or usage')
            return {'plan': plan, 'before': describe(view), 'after': describe(after), 'approval_and_usage_unchanged': True}
        routes = (await client.get('/openapi.json')).json()['paths']
        problems = settlement_preconditions(view, routes)
        body = {'attempt_id': C08['attempt_id'], 'method': 'reserved', 'reason': STATEMENT}
        prepared = {'endpoint': f'POST /api/team/{SID}/model-budget/reconcile', 'body': body, 'preconditions_unmet': problems,
                    'projected': {'stop_cleared': True, 'accounted_tokens': EXPECTED['reported_tokens'] + C08['reserved_tokens'],
                                  'accounted_cost_microusd': EXPECTED['reported_cost_microusd'] + C08['reserved_cost_microusd'],
                                  'reservations': 'unchanged and never refunded', 'c08_actual_usage_and_billing': 'still unknown'}}
        if arguments.owner_approval is None:
            return {**prepared, 'executed': False}
        require(arguments.owner_approval == STATEMENT, 'the owner approval does not match the exact statement')
        require(not problems, 'the live ledger differs from the prepared state: ' + '; '.join(problems))
        answer = await client.post(f'/api/team/{SID}/model-budget/reconcile', json=body)  # once; never retried
        after = await budget(client)
        return {**prepared, 'executed': True, 'http_status': answer.status_code, 'after': describe(after)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=['status', 'quote-plan', 'quote-refresh', 'settle'])
    parser.add_argument('--owner-approval')
    parsed = parser.parse_args()
    try:
        print(json.dumps(asyncio.run(main(parsed)), indent=1, default=str))
    except Refused as reason:
        print(json.dumps({'refused': str(reason)}))
        sys.exit(1)
