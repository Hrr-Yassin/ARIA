"""Guards of the recovery tool: no settlement without the exact statement and ledger, no route change. Offline."""
import argparse
import unittest
from unittest.mock import AsyncMock, patch

from integration import openrouter_recovery as tool

ROUTES = {'/api/team/{session_id}/model-budget/reconcile': {}}


def ledger(**changes):
    attempt = {'id': tool.C08['attempt_id'], 'state': 'failed', 'error_code': 'rate_limited', 'reserved_tokens': 10_797,
               'reserved_cost_microusd': 315, 'reported_tokens': None, 'reported_cost_microusd': None, 'reconciliation': None}
    settled = [{'id': f'earlier-{n}', 'state': 'failed', 'reported_cost_microusd': None, 'reconciliation': {'basis': 'estimate'}} for n in range(2)]
    view = {'admission': {'reasons': ['unknown_usage']}, 'usage': {**tool.EXPECTED, 'stopped': True, 'stop_reason': 'unknown_usage'},
            'limits': {'tariffs': []}, 'approved_at': 'then', 'attempts': [attempt, *settled], 'tariff_quotes': {}}
    for path, value in changes.items():
        target = view
        *parents, last = path.split('__')
        for part in parents:
            target = target[int(part)] if part.isdigit() else target[part]
        target[last] = value
    return view


class Answer:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def json(self):
        return self.data


class Client:
    def __init__(self, view, refreshed=None):
        self.view, self.refreshed, self.posts, self.headers = view, refreshed, [], {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def get(self, path):
        return Answer({'paths': ROUTES} if path == '/openapi.json' else self.view)

    async def post(self, path, json=None):
        self.posts.append((path, json))
        return Answer(self.refreshed or {})


class GuardTests(unittest.IsolatedAsyncioTestCase):
    async def run_tool(self, client, command, approval=None, plan=None):
        with patch.object(tool.httpx, 'AsyncClient', return_value=client), patch.object(tool, 'sign_in', AsyncMock()), \
                patch.object(tool, 'live_quote', AsyncMock(return_value=plan or {})):
            return await tool.main(argparse.Namespace(command=command, owner_approval=approval))

    def test_the_prepared_ledger_is_accepted_and_every_difference_is_not(self):
        self.assertEqual(tool.settlement_preconditions(ledger(), ROUTES), [])
        self.assertTrue(tool.settlement_preconditions(ledger(), {}))
        for change in ({'attempts__0__state': 'succeeded'}, {'attempts__0__reconciliation': {'x': 1}}, {'attempts__0__reserved_tokens': 10_798},
                       {'attempts__0__reserved_cost_microusd': 316}, {'attempts__0__reported_tokens': 5}, {'usage__stopped': False},
                       {'usage__stop_reason': 'provider_overrun'}, {'usage__calls': 4}, {'usage__reported_cost_microusd': 1191},
                       {'attempts__1__reconciliation': None}, {'attempts__2__state': 'reserved'}):
            with self.subTest(change=change):
                self.assertTrue(tool.settlement_preconditions(ledger(**change), ROUTES))

    async def test_nothing_is_posted_without_the_exact_statement(self):
        client = Client(ledger())
        self.assertFalse((await self.run_tool(client, 'settle'))['executed'])
        for statement in ('', 'yes', tool.STATEMENT + ' ', tool.STATEMENT.replace('unknown', 'zero')):
            with self.assertRaises(tool.Refused):
                await self.run_tool(client, 'settle', statement)
        self.assertEqual(client.posts, [])

    async def test_a_changed_ledger_refuses_even_an_exact_statement(self):
        client = Client(ledger(usage__calls=4))
        with self.assertRaises(tool.Refused):
            await self.run_tool(client, 'settle', tool.STATEMENT)
        self.assertEqual(client.posts, [])

    async def test_the_approved_settlement_is_posted_once_and_as_prepared(self):
        client = Client(ledger())
        result = await self.run_tool(client, 'settle', tool.STATEMENT)
        self.assertTrue(result['executed'])
        self.assertEqual(client.posts, [(f'/api/team/{tool.SID}/model-budget/reconcile', {
            'attempt_id': tool.C08['attempt_id'], 'method': 'reserved', 'reason': tool.STATEMENT})])

    async def test_a_refresh_that_would_change_the_route_is_refused(self):
        client = Client(ledger(), {'endpoint': tool.ROUTE})
        with self.assertRaises(tool.Refused):
            await self.run_tool(client, 'quote-refresh', plan={'route_unchanged': False})
        self.assertEqual(client.posts, [])
        await self.run_tool(client, 'quote-refresh', plan={'route_unchanged': True})
        self.assertEqual(client.posts, [(f'/api/team/{tool.SID}/model-tariff/refresh', None)])

    async def test_a_stored_quote_for_another_route_is_reported(self):
        with self.assertRaises(tool.Refused):
            await self.run_tool(Client(ledger(), {'endpoint': 'elsewhere/fp8'}), 'quote-refresh', plan={'route_unchanged': True})

    async def test_only_a_loopback_api_is_used(self):
        for base in ('https://example.test', 'http://127.0.0.1.example.test:7000', 'http://192.0.2.1:7000'):
            with patch.object(tool, 'BASE', base), self.assertRaises(tool.Refused):
                await self.run_tool(Client(ledger()), 'status')

    async def test_planning_never_writes(self):
        client = Client(ledger())
        for command in ('status', 'quote-plan', 'settle'):
            await self.run_tool(client, command)
        self.assertEqual(client.posts, [])


if __name__ == '__main__':
    unittest.main()
