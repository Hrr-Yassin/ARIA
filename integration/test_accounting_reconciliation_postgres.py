"""Owner-controlled OpenRouter recovery on disposable PostgreSQL.

Generations are synthetic and all provider I/O is mocked. Nothing sends inference.
"""
from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import AsyncMock, patch
import uuid

MODEL = 'deepseek/deepseek-v4-flash'


def require_disposable() -> None:
    from sqlalchemy.engine import make_url

    if (os.environ.get('ARIA_INTEGRATION') != '1'
            or not (make_url(os.environ['DATABASE_URL']).database or '').endswith('_test')):
        raise RuntimeError('Disposable *_test PostgreSQL is required')


@unittest.skipUnless(os.environ.get('ARIA_INTEGRATION') == '1', 'requires disposable PostgreSQL')
class AccountingReconciliationPostgres(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        require_disposable()
        subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], check=True)

    async def asyncSetUp(self):
        from config.settings import settings
        from llm.engagement_budget import ModelLimits, model_accounting
        from llm.pool_manager import pool_manager
        from llm.provider_tariffs import select_quote
        from memory.database_models import PentestSession, User, UserAPIKey, async_session, engine

        self.enterContext(patch.object(settings, 'LLM_ROUTING', 'cloud'))
        await engine.dispose()
        self.addAsyncCleanup(engine.dispose)
        self.owner, self.foreign, self.sid, self.other_sid, self.key_id = (str(uuid.uuid4()) for _ in range(5))
        self.accounting = model_accounting
        supported = ['response_format', 'structured_outputs', 'temperature', 'max_tokens']
        quote = select_quote(MODEL, [{'id': MODEL, 'supported_parameters': supported}],
            {'id': MODEL, 'endpoints': [{'tag': 'fixture/fp8', 'status': 0, 'supported_parameters': supported,
                                       'pricing': {'prompt': '0.00000001456', 'completion': '0.00000002912'}}]})
        async with async_session() as db:
            db.add_all([User(id=user, username=user, password_hash='unused') for user in (self.owner, self.foreign)])
            await db.flush()
            db.add_all([PentestSession(id=sid, user_id=self.owner, target='fixture.invalid', scope={},
                                       metadata_={'model_tariffs': {MODEL: quote}})
                        for sid in (self.sid, self.other_sid)])
            db.add(UserAPIKey(id=self.key_id, user_id=self.owner, provider='openrouter', is_active=True,
                              encrypted_key=pool_manager.encrypt_key('fixture-only-read-key')))
            await db.commit()
        limits = ModelLimits(max_cost_microusd=50_000, tariffs=[{'provider': 'openrouter', 'model': MODEL,
            'microusd_per_million': quote['microusd_per_million'], 'quote_id': quote['id']}])
        await self.accounting.configure(self.sid, self.owner, limits)

    async def reserve(self, *, check_only=False, prompt='Fixture'):
        from llm.engagement_budget import engagement_context

        binding = engagement_context.set({'session_id': self.sid, 'owner': self.owner})
        try:
            return await self.accounting.reserve(self.owner, 'openrouter', MODEL, prompt, '', check_only=check_only,
                                                 provider_key_id=self.key_id)
        finally:
            engagement_context.reset(binding)

    async def audit_rows(self):
        from sqlalchemy import select
        from memory.database_models import DecisionLog, async_session

        async with async_session() as db:
            return (await db.execute(select(DecisionLog).where(
                DecisionLog.session_id == self.sid, DecisionLog.decision_type == 'model_accounting_reconciled'
            ))).scalars().all()

    def retain(self, name: str, result: dict):
        if destination := os.environ.get('ARIA_RECONCILIATION_SQL_DIR'):
            with (Path(destination) / f'{name}.json').open('x', encoding='utf-8') as handle:
                json.dump(result, handle, indent=2)
                handle.write('\n')

    async def test_conservative_settlement_requires_owner_and_preserves_unknown_billing(self):
        import httpx
        from fastapi import HTTPException

        from api.main import app
        from memory.database_models import DecisionLog, User, UserRole, async_session
        from security.credentials import hash_password

        password = 'fixture-' + uuid.uuid4().hex
        async with async_session() as db:
            for user_id in (self.owner, self.foreign):
                user = await db.get(User, user_id)
                user.password_hash = hash_password(password)
                user.role = UserRole.ADMIN
            await db.commit()

        attempt = await self.reserve(prompt='x' * 2603)
        self.assertEqual((attempt['reserved_tokens'], attempt['reserved_cost_microusd']), (10797, 315))
        await self.accounting.settle(attempt, {'success': False, 'error': 'rate_limited',
                                               'provider_error': {'http_status': 429, 'code': 429}})
        async with async_session() as db:
            original = (await db.get(DecisionLog, attempt['id'])).metadata_
        self.assertEqual(original['provider_key_id'], self.key_id)

        view = f'/api/mission/{self.sid}/accounting'
        team_budget = f'/api/team/{self.sid}/model-budget'
        reconcile = team_budget + '/reconcile'
        body = {'attempt_id': attempt['id'], 'method': 'reserved',
                'reason': 'Fixture owner accepts full reservation with actual provider billing unknown'}

        async def login(client, username):
            response = await client.post('/api/login', json={'username': username, 'password': password})
            self.assertEqual(response.status_code, 200)
            return {'Authorization': 'Bearer ' + response.json()['token']}

        async with AsyncExitStack() as stack:
            def client():
                return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1')

            owner = await stack.enter_async_context(client())
            foreign = await stack.enter_async_context(client())
            owner_auth, foreign_auth = await login(owner, self.owner), await login(foreign, self.foreign)
            provider_get = stack.enter_context(patch('llm.openrouter_client.fetch_generation_usage',
                                                     AsyncMock(side_effect=AssertionError('Unexpected receipt lookup'))))
            provider_post = stack.enter_context(patch('llm.request_metrics.RequestMetrics.post',
                                                      AsyncMock(side_effect=AssertionError('Unexpected inference'))))
            before = await owner.get(view)
            self.assertEqual(before.status_code, 200)
            self.assertEqual(before.headers.get('cache-control'), 'no-store')
            initial = before.json()
            self.assertEqual(initial['admission']['reasons'], ['unknown_usage'])
            self.assertEqual(initial['admission']['remaining']['cost_microusd'], 49685)
            self.assertIsNone(initial['attempts'][0]['reconciliation'])
            self.assertEqual((await owner.post(reconcile, json=body)).status_code, 401)  # Cookie only.
            self.assertEqual((await foreign.get(view)).status_code, 404)
            self.assertEqual((await foreign.post(reconcile, json=body, headers=foreign_auth)).status_code, 404)
            self.assertEqual((await owner.post(reconcile, headers=owner_auth,
                                               json={**body, 'confirmed_cost_microusd': 0})).status_code, 422)
            with self.assertRaises(HTTPException) as fenced:
                await self.reserve(check_only=True)
            self.assertEqual(fenced.exception.detail['code'], 'model_accounting_inconsistent')
            self.assertEqual(await self.audit_rows(), [])

            browser = None
            if assets := os.environ.get('ARIA_RECONCILIATION_MISSION_ASSETS'):
                from integration.accounting_browser import accounting_browser
                browser = await stack.enter_async_context(accounting_browser(
                    self.sid, self.owner, password, Path(assets), Path(os.environ['ARIA_RECONCILIATION_SQL_DIR'])))
                await browser(False)

            submits = await asyncio.gather(*(owner.post(reconcile, json=body, headers=owner_auth) for _ in range(2)))
            self.assertEqual(sorted(response.status_code for response in submits), [200, 409])
            settled = next(response.json()['reconciliation'] for response in submits if response.is_success)
            self.assertEqual((settled['confirmed_tokens'], settled['confirmed_cost_microusd']), (None, None))
            self.assertEqual((settled['estimated_tokens'], settled['estimated_cost_microusd']), (10797, 315))
            self.assertTrue(settled['resumed'])
            final = (await owner.get(view)).json()
            self.assertEqual(final['limits'], initial['limits'])
            self.assertEqual(final['admission']['state'], 'undetermined')
            self.assertEqual(final['admission']['remaining'], initial['admission']['remaining'])
            self.assertEqual((final['usage']['reported_cost_microusd'], final['usage']['unknown_cost_calls']), (315, 1))
            row, = final['attempts']
            self.assertEqual(row['id'], attempt['id'])
            self.assertEqual(row['error_code'], 'rate_limited')
            self.assertIsNone(row['reported_cost_microusd'])
            self.assertIsNone(row['provider_usage'])
            self.assertEqual(row['reconciliation'], {'method': 'reserved', 'estimated_tokens': 10797,
                'estimated_cost_microusd': 315, 'confirmed_tokens': None, 'confirmed_cost_microusd': None,
                'provider_receipt': None})
            self.assertNotIn('provider_key_id', (await owner.get(team_budget)).json()['attempts'][0])
            self.assertEqual(await self.reserve(check_only=True), {'ready': True})
            provider_get.assert_not_awaited()
            provider_post.assert_not_awaited()
            if browser:
                await browser(True)

        audit, = await self.audit_rows()
        self.assertEqual((audit.user_id, audit.human_involved, audit.human_decision, audit.metadata_),
                         (self.owner, True, 'settle_reserved', settled))
        async with async_session() as db:
            retained = (await db.get(DecisionLog, attempt['id'])).metadata_
        self.assertEqual(retained, {**original, 'reconciliation': settled})
        self.retain('conservative-settlement-contract', {'fixture': True, 'before': initial, 'after': final,
            'audit_id': audit.id, 'duplicate_http_status': 409, 'owner_bearer_required': True,
            'foreign_admin_http_status': 404, 'attempt_and_key_retained': True, 'inference_calls': 0})

    async def test_verified_zero_receipt_is_owner_bound_and_applied_once(self):
        import httpx
        from fastapi import HTTPException

        attempt = await self.reserve()
        generation_id = 'gen-' + uuid.uuid4().hex
        await self.accounting.settle(attempt, {'success': False, 'error': 'provider_response_incomplete',
                                               'provider_usage': {'id': generation_id, 'model': MODEL}})
        with self.assertRaises(HTTPException) as stopped:
            await self.reserve(check_only=True)
        self.assertEqual(stopped.exception.detail['code'], 'model_accounting_inconsistent')

        sent = []
        both_read = asyncio.Event()

        async def get(url, *, params, headers):
            self.assertEqual(url, 'https://openrouter.ai/api/v1/generation')
            self.assertEqual(params, {'id': generation_id})
            self.assertTrue(headers.get('Authorization') == 'Bearer fixture-only-read-key')
            sent.append(params['id'])
            if len(sent) == 2:
                both_read.set()
            await asyncio.wait_for(both_read.wait(), timeout=10)
            return httpx.Response(200, json={'data': {'id': generation_id, 'model': MODEL,
                'native_tokens_prompt': 0, 'native_tokens_completion': 0, 'total_cost': 0}})

        client = AsyncMock()
        client.get.side_effect = get
        context = AsyncMock()
        context.__aenter__.return_value = client
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=context):
            with self.assertRaises(HTTPException) as denied:
                await self.accounting.reconcile_unknown(self.sid, self.foreign, attempt['id'],
                    'Foreign owner', method='provider_receipt')
            self.assertEqual(denied.exception.status_code, 404)
            with self.assertRaises(HTTPException) as wrong_engagement:
                await self.accounting.reconcile_unknown(self.other_sid, self.owner, attempt['id'],
                    'Wrong engagement', method='provider_receipt')
            self.assertEqual(wrong_engagement.exception.status_code, 409)
            client.get.assert_not_awaited()

            outcomes = await asyncio.gather(*(self.accounting.reconcile_unknown(
                self.sid, self.owner, attempt['id'], 'Verify original generation', method='provider_receipt')
                for _ in range(2)), return_exceptions=True)
            winner, = [result for result in outcomes if isinstance(result, dict)]
            duplicate, = [result for result in outcomes if isinstance(result, HTTPException)]
            self.assertEqual(duplicate.status_code, 409)
            self.assertEqual(client.get.await_count, 2)
            client.post.assert_not_awaited()

        settlement = winner['reconciliation']
        self.assertEqual((settlement['confirmed_tokens'], settlement['confirmed_cost_microusd']), (0, 0))
        self.assertEqual((settlement['estimated_tokens'], settlement['estimated_cost_microusd']), (None, None))
        self.assertEqual(settlement['provider_receipt']['id'], generation_id)
        self.assertEqual(winner['usage']['reserved_cost_microusd'], attempt['reserved_cost_microusd'])
        self.assertTrue(settlement['resumed'])
        row, = await self.audit_rows()
        self.assertTrue(row.human_involved)
        self.assertEqual(row.human_decision, 'settle_provider')
        original = await self.accounting.status(self.sid, self.owner)
        saved, = original['attempts']
        self.assertEqual(saved['id'], attempt['id'])
        self.assertIsNone(saved['reported_cost_microusd'])
        self.assertNotIn('provider_key_id', saved)
        await self.accounting.settle(attempt, {'success': True, 'tokens_used': 5, 'cost_microusd': 1})
        self.assertEqual(await self.accounting.status(self.sid, self.owner), original)
        self.assertTrue((await self.reserve(check_only=True))['ready'])
        self.retain('verified-zero', {'attempt': saved, 'usage': original['usage'],
          'foreign_owner': denied.exception.status_code, 'cross_engagement': wrong_engagement.exception.status_code,
          'duplicate_reconciliation': duplicate.status_code, 'provider_metadata_fixture_calls': len(sent),
          'duplicate_response_changed_ledger': False, 'owner_audits': 1, 'inference_calls': 0})

    async def test_interrupted_settlement_rolls_back_and_recovers_once(self):
        attempt = await self.reserve()
        await self.accounting.settle(attempt, {'success': False, 'error': 'rate_limited',
                                               'provider_error': {'http_status': 429}})
        before = await self.accounting.status(self.sid, self.owner)

        async def child(phase, expected_code):
            proc = await asyncio.create_subprocess_exec(sys.executable, '-m',
                'integration.test_accounting_reconciliation_postgres', phase, self.sid, self.owner, attempt['id'],
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                raise
            self.assertEqual(proc.returncode, expected_code)
            return json.loads(stdout.splitlines()[-1])

        interrupted = await child('interrupt', 77)
        self.assertTrue(interrupted['uncommitted_flush_completed'])
        self.assertEqual(await self.accounting.status(self.sid, self.owner), before)
        self.assertFalse(await self.audit_rows())
        recovered = await child('recover', 0)
        self.assertNotEqual(interrupted['pid'], recovered['pid'])
        self.assertEqual(recovered['repeat_http_status'], 409)
        self.assertEqual(recovered['settlement']['estimated_cost_microusd'], attempt['reserved_cost_microusd'])
        self.assertIsNone(recovered['settlement']['confirmed_cost_microusd'])
        row, = await self.audit_rows()
        self.assertEqual(row.metadata_, recovered['settlement'])
        after = await self.accounting.status(self.sid, self.owner)
        self.assertEqual(after['usage']['reported_cost_microusd'], attempt['reserved_cost_microusd'])
        self.assertEqual(after['usage']['reserved_cost_microusd'], before['usage']['reserved_cost_microusd'])
        self.assertTrue((await self.reserve(check_only=True))['ready'])
        self.retain('interrupted-settlement', {'interrupted': interrupted, 'recovered': recovered,
            'rollback_restored_original_ledger': True, 'owner_audits': 1,
            'before_usage': before['usage'], 'after_usage': after['usage'], 'inference_calls': 0})


async def settle_in_child(phase: str, sid: str, owner: str, attempt_id: str):
    from fastapi import HTTPException
    from sqlalchemy.ext.asyncio import AsyncSession
    from llm.engagement_budget import model_accounting
    from memory.database_models import engine

    async def interrupt(db):
        await db.flush()
        print(json.dumps({'pid': os.getpid(), 'uncommitted_flush_completed': True}), flush=True)
        os._exit(77)

    try:
        if phase == 'interrupt':
            with patch.object(AsyncSession, 'commit', interrupt):
                await model_accounting.reconcile_unknown(sid, owner, attempt_id, 'Interrupted owner estimate')
        else:
            result = await model_accounting.reconcile_unknown(sid, owner, attempt_id, 'Owner estimates full reservation')
            try:
                await model_accounting.reconcile_unknown(sid, owner, attempt_id, 'Duplicate submission')
            except HTTPException as exc:
                status = exc.status_code
            else:
                raise AssertionError('Duplicate settlement was accepted')
            print(json.dumps({'pid': os.getpid(), 'settlement': result['reconciliation'], 'repeat_http_status': status}))
    finally:
        await engine.dispose()


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] in ('interrupt', 'recover'):
        require_disposable()
        asyncio.run(settle_in_child(*sys.argv[1:]))
    else:
        unittest.main()
