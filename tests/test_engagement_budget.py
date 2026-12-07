"""Physical-call accounting, conservative reservations and unknown provider costs."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from fastapi import HTTPException
from llm.base_llm import usage_metrics
from llm.engagement_budget import (
    ModelAccounting, ModelLimits, engagement_context, task_context, reservation_ceiling,
)
from llm.pool_manager import LLMPoolManager
from tests.support import OfflineCase
from tests.test_provider_tariffs import fixture_quote


MODEL = fixture_quote()[0]


class EngagementBudgets(OfflineCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.accounting=ModelAccounting()
        self.session=SimpleNamespace(metadata_={})
        self.rows=[]
        self.db=SimpleNamespace(add=self.rows.append,commit=AsyncMock())
        cm=AsyncMock();cm.__aenter__.return_value=self.db
        self.cm=cm
        self.model_token=engagement_context.set({'session_id':'engagement','owner':'owner'})
        self.task_token=task_context.set(None)
        self.factory=patch('llm.engagement_budget.async_session',return_value=cm)
        self.owned=patch('llm.engagement_budget.owned_engagement',AsyncMock(return_value=self.session))
        self.factory.start();self.owned.start()

    async def asyncTearDown(self):
        self.factory.stop();self.owned.stop()
        task_context.reset(self.task_token);engagement_context.reset(self.model_token)
        await super().asyncTearDown()

    async def configure(self, **changes):
        from llm.provider_tariffs import select_quote

        quote = select_quote(*fixture_quote())
        self.session.metadata_['model_tariffs'] = {MODEL: quote}
        await self.accounting.configure('engagement', 'owner', ModelLimits(tariffs=[{
            'provider': 'openrouter', 'model': MODEL, 'quote_id': quote['id'],
            'microusd_per_million': quote['microusd_per_million'],
        }], **changes))

    async def test_limits_default_deny_unpriced_and_missing_engagement(self):
        with self.assertRaises(HTTPException):
            await self.accounting.reserve('owner', 'openrouter', MODEL,'prompt','')
        engagement_context.set(None)
        with self.assertRaises(HTTPException):
            await self.accounting.reserve('owner', 'openrouter', MODEL,'prompt','')
        self.assertEqual(self.rows,[])

    async def test_saved_review_requires_explicit_budget_before_openrouter(self):
        from llm.saved_review_privacy import saved_review

        token = saved_review.set(True)
        try:
            for check_only in (True, False):
                with self.assertRaises(HTTPException) as error:
                    await self.accounting.reserve('owner', 'openrouter', MODEL, 'prompt', '', check_only=check_only)
                self.assertEqual(error.exception.detail['code'], 'model_budget_approval_required')
            self.assertEqual(self.rows, [])
            self.assertNotIn('model_usage', self.session.metadata_)
            await self.configure()
            self.assertTrue((await self.accounting.reserve(
                'owner', 'openrouter', MODEL, 'prompt', '', check_only=True))['ready'])
            await self.accounting.reserve('owner', 'openrouter', MODEL, 'prompt', '')
            self.assertEqual(self.session.metadata_['model_usage']['calls'], 1)
        finally:
            saved_review.reset(token)

    async def test_stored_application_map_denial_prevents_reservation(self):
        from llm.planner_errors import budget_error
        from memory.application_map import fresh, seal

        await self.accounting.configure('engagement', 'owner', ModelLimits(max_cost_microusd=0))
        self.session.metadata_['application_mapping'] = True
        self.db.get = AsyncMock(return_value=SimpleNamespace(metadata_={'sealed': seal(fresh())}))
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [])))
        summary = await self.accounting.status('engagement', 'owner')
        self.assertEqual(summary['admission']['state'], 'blocked')
        self.assertIn('model_provider_sharing_denied', summary['admission']['reasons'])
        self.assertEqual(summary['application_data_policy'], {
            'state': 'configured', 'revision': 0, 'retention_days': 7, 'provider_sharing': 'deny',
        })
        self.assertEqual(summary['attempts'], [])
        for check_only in (True, False):
            with self.assertRaises(HTTPException) as error:
                await self.accounting.reserve('owner', 'openrouter', MODEL, 'prompt', '', check_only=check_only)
            self.assertEqual(error.exception.status_code, 403)
            self.assertEqual(budget_error(error.exception), 'model_provider_sharing_denied')
        self.assertNotIn('model_usage', self.session.metadata_)
        self.assertEqual([row.decision_type for row in self.rows], ['model_limits'])

    async def test_missing_or_unreadable_application_map_blocks_admission(self):
        self.db.get = AsyncMock()
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [])))
        self.assertEqual((await self.accounting.status('engagement', 'owner'))['application_data_policy'],
                         {'state': 'unconfigured'})
        self.db.get.assert_not_awaited()
        self.session.metadata_['application_mapping'] = True

        for stored in (None, SimpleNamespace(metadata_={'sealed': 'invalid-fixture-seal'})):
            with self.subTest(map_missing=stored is None):
                self.db.get.return_value = stored
                status = await self.accounting.status('engagement', 'owner')
                self.assertEqual(status['application_data_policy'], {'state': 'unavailable'})
                self.assertEqual(status['admission']['state'], 'blocked')
                self.assertIn('model_provider_sharing_unavailable', status['admission']['reasons'])
                with self.assertRaises(HTTPException) as error:
                    await self.accounting.reserve('owner', 'openrouter', MODEL, 'prompt', '')
                self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(self.rows, [])
        self.assertNotIn('model_usage', self.session.metadata_)

    async def test_reservations_survive_changed_limits_and_missing_usage(self):
        await self.configure(max_calls=1)
        attempt=await self.accounting.reserve('owner', 'openrouter', MODEL,'prompt','')
        self.assertEqual(self.session.metadata_['model_usage']['calls'],1)
        row=next(row for row in self.rows if row.id==attempt['id'])
        self.db.get=AsyncMock(return_value=row)
        self.db.execute=AsyncMock(return_value=SimpleNamespace(scalar_one=lambda:self.session))
        await self.accounting.settle(attempt,{'success':False})
        self.assertEqual(self.session.metadata_['model_usage']['unknown_cost_calls'],1)
        self.assertEqual(self.session.metadata_['model_usage']['unknown_usage_calls'],1)
        reserved=self.session.metadata_['model_usage']['reserved_tokens']
        await self.configure(max_calls=1)
        self.assertEqual(self.session.metadata_['model_usage']['reserved_tokens'],reserved)
        with self.assertRaises(HTTPException):
            await ModelAccounting().reserve('owner', 'openrouter', MODEL,'next','')
        await self.accounting.settle(attempt,{'success':False})
        self.assertEqual(self.session.metadata_['model_usage']['unknown_cost_calls'],1)

    async def test_hosted_missing_cost_stops_even_with_known_tokens(self):
        from llm.provider_tariffs import select_quote
        quote = select_quote(MODEL, [{'id': MODEL, 'supported_parameters': ['response_format', 'structured_outputs']}], {
            'id': MODEL, 'endpoints': [{'status': 0, 'tag': 'fixture',
            'supported_parameters': ['response_format', 'structured_outputs', 'temperature', 'max_tokens'],
            'pricing': {'prompt': '0.00000009', 'completion': '0.00000018'}}]})
        self.session.metadata_['model_tariffs'] = {MODEL: quote}
        await self.accounting.configure('engagement', 'owner', ModelLimits(tariffs=[{
            'provider': 'openrouter', 'model': MODEL, 'microusd_per_million': 180000, 'quote_id': quote['id']}]))
        attempt = await self.accounting.reserve('owner', 'openrouter', MODEL, 'x', '')
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(attempt, {'success': True, 'tokens_used': 10})
        with self.assertRaises(HTTPException):
            await self.accounting.reserve('owner', 'openrouter', MODEL, 'x', '')

    async def test_failed_hosted_call_with_unknown_usage_stops_and_schema_is_reserved(self):
        from tests.test_provider_tariffs import fixture_quote
        from llm.provider_tariffs import select_quote
        from llm.base_llm import response_schema
        quote = select_quote(*fixture_quote())
        self.session.metadata_['model_tariffs'] = {quote['model']: quote}
        await self.accounting.configure('engagement', 'owner', ModelLimits(tariffs=[{
            'provider':'openrouter', 'model':quote['model'], 'quote_id':quote['id'],
            'microusd_per_million':quote['microusd_per_million']}]))
        schema = response_schema.set({'description': 'x' * 9000})
        try:
            attempt = await self.accounting.reserve('owner', 'openrouter', quote['model'], 'x', '')
        finally:
            response_schema.reset(schema)
        self.assertGreater(attempt['reserved_tokens'], 17000)
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda:self.session))
        await self.accounting.settle(attempt, {'success':False, 'error':'timeout'})
        self.assertEqual(self.session.metadata_['model_usage']['stop_reason'], 'unknown_usage')
        with self.assertRaises(HTTPException):
            await self.accounting.reserve('owner', 'openrouter', quote['model'], 'x', '')

    async def test_token_cost_limits_and_overrun_stop(self):
        for limits in ({'max_tokens':1},{'max_cost_microusd':1}):
            self.session.metadata_={}
            await self.configure(**limits)
            with self.assertRaises(HTTPException):
                await self.accounting.reserve('owner', 'openrouter', MODEL,'x','')
        self.session.metadata_={}
        await self.configure()
        attempt=await self.accounting.reserve('owner', 'openrouter', MODEL,'x','')
        row=next(row for row in self.rows if row.id==attempt['id'])
        self.db.get=AsyncMock(return_value=row)
        self.db.execute=AsyncMock(return_value=SimpleNamespace(scalar_one=lambda:self.session))
        await self.accounting.settle(attempt,{'success':True,'tokens_used':attempt['reserved_tokens']+1})
        with self.assertRaises(HTTPException):
            await self.accounting.reserve('owner', 'openrouter', MODEL,'x','')

    async def test_storage_failure_and_rate_limit_do_not_trigger_another_generation(self):
        manager = LLMPoolManager()
        rows = [SimpleNamespace(id=str(i), provider='openrouter',
            encrypted_key=manager.encrypt_key('offline-provider-value'), is_active=True, requests_used=0,
            requests_limit=10, cooldown_until=None, last_error='', label='test') for i in range(2)]
        manager.load_user_keys('owner', rows)
        client = SimpleNamespace(query=AsyncMock(return_value={'success': False, 'error': 'rate_limited'}))
        with patch.object(manager, '_reserve_key', AsyncMock(return_value=True)), \
             patch('llm.pool_manager.OpenRouterClient', return_value=client), \
             patch('llm.engagement_budget.model_accounting.reserve',
                   AsyncMock(return_value={'id': 'first-attempt'})) as reservations, \
             patch('llm.engagement_budget.model_accounting.settle', AsyncMock()) as settlement:
            result = await manager._query_for_task('owner', 'output_analysis', 'x')
        self.assertEqual(result['error'], 'rate_limited')
        client.query.assert_awaited_once()
        reservations.assert_awaited_once()
        settlement.assert_awaited_once()

        manager.load_user_keys('owner', rows)
        client.query.reset_mock()
        with patch.object(manager, '_reserve_key', AsyncMock(return_value=True)), \
             patch('llm.pool_manager.OpenRouterClient', return_value=client), \
             patch('llm.engagement_budget.model_accounting.reserve', AsyncMock(side_effect=RuntimeError('storage unavailable'))):
            with self.assertRaises(RuntimeError):
                await manager._query_for_task('owner', 'output_analysis', 'x')
        client.query.assert_not_awaited()

    async def test_provider_usage_preserves_unknown_and_rounds_reported_cost(self):
        self.assertEqual(usage_metrics({}),{'tokens_used':None,'cost_microusd':None})
        self.assertEqual(usage_metrics({'total_tokens':12,'cost':'0.0000011'}),{'tokens_used':12,'cost_microusd':2})
        self.assertIsNone(usage_metrics({'total_tokens':True,'cost':'NaN'})['tokens_used'])
        self.assertGreater(reservation_ceiling('🔬','',1000000)[0],4096)

    async def test_attempt_ledger_preserves_components_and_sanitized_timings(self):
        from llm.engagement_budget import engagement_context, bound_model_context
        engagement_context.set(bound_model_context('engagement', 'owner', 'mission-run'))
        await self.configure()
        attempt = await self.accounting.reserve('owner', 'openrouter', MODEL, 'x', '')
        self.assertEqual(attempt['run_id'], 'mission-run')
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(attempt, {'success': False, 'tokens_used': 5,
            'input_tokens': 0, 'output_tokens': 5, 'cost_microusd': 1,
            'timings': {'provider_attempt_ms': 14.5, 'http_attempts': 1,
                        'private-sentinel': 'secret', 'structured_validation_ms': float('nan')}})
        self.assertEqual(row.metadata_['input_tokens'], 0)
        self.assertEqual(row.metadata_['output_tokens'], 5)
        self.assertEqual(row.metadata_['timings']['provider_attempt_ms'], 14.5)
        self.assertIsNone(row.metadata_['timings']['structured_validation_ms'])
        self.assertNotIn('private-sentinel', str(row.metadata_))

    def test_correlation_is_preserved_only_for_the_same_owner_and_session(self):
        from llm.engagement_budget import engagement_context, bound_model_context
        token = engagement_context.set({'session_id': 'one', 'owner': 'owner', 'run_id': 'mission-one'})
        try:
            self.assertEqual(bound_model_context('one', 'owner')['run_id'], 'mission-one')
            self.assertNotIn('run_id', bound_model_context('two', 'owner'))
            self.assertNotIn('run_id', bound_model_context('one', 'outsider'))
            self.assertNotIn('run_id', bound_model_context('one', 'owner', 'untrusted\nvalue'))
        finally:
            engagement_context.reset(token)

    async def test_logical_request_groups_attempts_without_inventing_physical_calls(self):
        from llm.engagement_budget import model_request_context
        await self.configure()
        logical = {'id': 'fixture-logical-request', 'reserved_attempts': 0}
        token = model_request_context.set(logical)
        try:
            first = await self.accounting.reserve('owner', 'openrouter', MODEL, 'x', '')
            second = await self.accounting.reserve('owner', 'openrouter', MODEL, 'x', '')
            self.assertEqual([first['attempt_index'], second['attempt_index']], [1, 2])
            self.assertEqual(first['logical_request_id'], second['logical_request_id'])
            self.assertEqual(logical['reserved_attempts'], 2)
            self.assertNotIn('physical_provider_calls', first)
            self.assertNotIn('physical_provider_calls', second)
        finally:
            model_request_context.reset(token)

    async def test_task_limits_and_cancelled_runs_deny_further_provider_calls(self):
        await self.configure()
        task_context.set({'id':'task-one','run_id':'run-one'})
        task={'id':'task-one','state':'running','run_id':'run-one',
              'budget':{'max_model_calls':0,'max_tokens':50000}}
        def events(*args):
            return [{'collection':'tasks','entity_id':'task-one','sequence':1,'data':task}]
        with patch('memory.team_tasks.team_store._events',AsyncMock(side_effect=events)):
            with self.assertRaises(HTTPException) as error:
                await self.accounting.reserve('owner', 'openrouter', MODEL,'x','')
            self.assertEqual(error.exception.status_code,429)
            task['budget']['max_model_calls']=10
            task['state']='cancelled'
            with self.assertRaises(HTTPException) as error:
                await self.accounting.reserve('owner', 'openrouter', MODEL,'x','')
            self.assertEqual(error.exception.status_code,409)
        self.assertNotIn('model_usage',self.session.metadata_)

    async def test_openrouter_preflight_is_read_only_and_enforces_quoted_limits(self):
        await self.configure(max_calls=1)
        before = dict(self.session.metadata_)
        rows = list(self.rows)
        self.db.commit.reset_mock()
        self.assertTrue((await self.accounting.reserve('owner', 'openrouter', MODEL, '', '', check_only=True))['ready'])
        self.assertEqual(self.session.metadata_, before)
        self.assertEqual(self.rows, rows)
        self.db.commit.assert_not_awaited()
        attempt = await self.accounting.reserve('owner', 'openrouter', MODEL, 'prompt', '')
        self.assertGreater(attempt['reserved_cost_microusd'], 0)
        self.assertEqual(self.session.metadata_['model_usage']['calls'], 1)
        with self.assertRaises(HTTPException) as error:
            await self.accounting.reserve('owner', 'openrouter', MODEL, '', '', check_only=True)
        self.assertEqual(error.exception.detail['code'], 'model_budget_exhausted')

    async def test_retired_pricing_is_readable_and_cannot_authorize_new_attempts(self):
        tariff = {'provider': 'groq', 'model': 'retired/model', 'microusd_per_million': 1000000}
        limits = ModelLimits(tariffs=[tariff])
        self.session.metadata_ = {'model_limits': limits.model_dump()}
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [])))
        summary = await self.accounting.status('engagement', 'owner')
        self.assertEqual(summary['configured_selection']['provider'], 'openrouter')
        self.assertEqual(summary['limits']['tariffs'][0], {**tariff, 'quote_id': None})
        with self.assertRaises(HTTPException) as error:
            await self.accounting.configure('engagement', 'owner', limits)
        self.assertEqual(error.exception.detail['code'], 'openrouter_required')
        for provider in ('groq', 'gemini', 'local'):
            with self.subTest(provider=provider), self.assertRaises(HTTPException) as error:
                await self.accounting.reserve('owner', provider, 'retired/model', '', '')
            self.assertEqual(error.exception.detail['code'], 'openrouter_required')
        self.assertEqual(self.rows, [])
        self.db.commit.assert_not_awaited()

    async def test_duplicate_tariffs_are_rejected_before_configuration(self):
        from pydantic import ValidationError
        tariff={'provider':'groq','model':'test','microusd_per_million':1000000}
        with self.assertRaises(ValidationError): ModelLimits(tariffs=[tariff,tariff])

    async def test_stale_budget_approval_cannot_replace_the_current_limits(self):
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [])))
        initial = (await self.accounting.status('engagement', 'owner'))['revision']
        other = (await self.accounting.status('other-engagement', 'owner'))['revision']
        self.assertNotEqual(other, initial)
        await self.accounting.configure('engagement', 'owner', ModelLimits(max_calls=4), expected_revision=initial)
        approved = await self.accounting.status('engagement', 'owner')
        self.assertNotEqual(approved['revision'], initial)
        with self.assertRaises(HTTPException) as conflict:
            await self.accounting.configure('engagement', 'owner', ModelLimits(max_calls=9), expected_revision=initial)
        self.assertEqual(conflict.exception.detail['code'], 'model_budget_stale')
        self.assertEqual((await self.accounting.status('engagement', 'owner'))['limits']['max_calls'], 4)
        self.assertEqual(len(self.rows), 1)


class UnknownUsageReconciliation(EngagementBudgets):
    async def configure_openrouter(self):
        from tests.test_provider_tariffs import fixture_quote
        from llm.provider_tariffs import select_quote
        quote = select_quote(*fixture_quote())
        self.session.metadata_['model_tariffs'] = {quote['model']: quote}
        await self.accounting.configure('engagement', 'owner', ModelLimits.model_validate({'tariffs': [{
            'provider': 'openrouter', 'model': quote['model'], 'quote_id': quote['id'],
            'microusd_per_million': quote['microusd_per_million']}]}))
        return quote['model']

    async def test_owner_settles_at_reservation_and_resumes_with_audit(self):
        model = await self.configure_openrouter()
        attempt = await self.accounting.reserve('owner', 'openrouter', model, 'x', '')
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(attempt, {'success': False, 'error': 'rate_limited'})
        self.assertTrue(self.session.metadata_['model_usage']['stopped'])
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [row])))
        result = await self.accounting.reconcile_unknown('engagement', 'owner', attempt['id'], 'HTTP 429; key shows no spend',
                                                         {'provider_usage_daily_usd': 0})
        usage = self.session.metadata_['model_usage']
        self.assertFalse(usage['stopped'])
        self.assertEqual(usage['reported_cost_microusd'], attempt['reserved_cost_microusd'])     # never understated
        self.assertEqual(result['reconciliation']['basis'], 'settled at full reservation (conservative)')
        self.assertIsNone(result['reconciliation']['confirmed_cost_microusd'])
        self.assertEqual(result['reconciliation']['estimated_cost_microusd'], attempt['reserved_cost_microusd'])
        self.assertEqual(self.rows[-1].decision_type, 'model_accounting_reconciled')
        self.assertTrue(self.rows[-1].human_involved)
        with self.assertRaises(HTTPException):          # cannot settle twice, nor when not stopped
            await self.accounting.reconcile_unknown('engagement', 'owner', attempt['id'], 'again')
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.reserve('owner', 'openrouter', model, 'x', '')            # accounting resumed

    async def test_settlement_survives_reservation_and_owner_resume_requires_all_settled(self):
        from memory.database_models import DecisionLog
        failed = lambda i: DecisionLog(id=f'a{i}', session_id='engagement', user_id='owner', decision_type='model_attempt',
            metadata_={'id': f'a{i}', 'state': 'failed', 'provider': 'openrouter',
                       'reported_cost_microusd': None, 'reserved_tokens': 100,
                       'reserved_cost_microusd': 10})
        rows = [failed(1), failed(2)]
        # Canonical ledger after two unknown attempts (no auxiliary counters survive reservations).
        self.session.metadata_['model_usage'] = {'calls': 2, 'reserved_tokens': 200, 'reserved_cost_microusd': 20,
            'reported_tokens': 0, 'reported_cost_microusd': 0, 'unknown_usage_calls': 2, 'unknown_cost_calls': 2,
            'stopped': True, 'stop_reason': 'unknown_usage'}
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows)))
        first = await self.accounting.reconcile_unknown('engagement', 'owner', 'a1', 'first')
        self.assertFalse(first['reconciliation']['resumed'])
        with self.assertRaises(HTTPException):
            await self.accounting.resume_if_settled('engagement', 'owner', 'too early')
        second = await self.accounting.reconcile_unknown('engagement', 'owner', 'a2', 'second')
        self.assertTrue(second['reconciliation']['resumed'])
        self.assertEqual(self.session.metadata_['model_usage']['reported_cost_microusd'], 20)

    async def test_partial_settlements_do_not_charge_known_values_twice_or_resume_early(self):
        model = await self.configure_openrouter()
        first, second = [await self.accounting.reserve('owner', 'openrouter', model, 'x', '') for _ in range(2)]
        rows = [row for row in self.rows if row.decision_type == 'model_attempt']
        self.db.get = AsyncMock(side_effect=rows)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(first, {'success': True, 'tokens_used': 5})
        await self.accounting.settle(second, {'success': False, 'error': 'timeout', 'cost_microusd': 3})
        self.db.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))

        record = await self.accounting.reconcile_unknown('engagement', 'owner', first['id'], 'Settle missing cost')
        self.assertTrue(record['usage']['stopped'])
        self.assertEqual(record['usage']['reported_tokens'], 5)
        self.assertEqual(record['reconciliation']['confirmed_tokens'], 5)
        self.assertIsNone(record['reconciliation']['estimated_tokens'])
        with self.assertRaises(HTTPException) as denial:
            await self.accounting.resume_if_settled('engagement', 'owner', 'Attempt early resume')
        self.assertEqual(denial.exception.detail['attempts'], [second['id']])

        record = await self.accounting.reconcile_unknown('engagement', 'owner', second['id'], 'Settle missing tokens')
        self.assertFalse(record['usage']['stopped'])
        self.assertEqual(record['usage']['reported_cost_microusd'], first['reserved_cost_microusd'] + 3)
        self.assertEqual(record['reconciliation']['confirmed_cost_microusd'], 3)
        self.assertEqual(record['reconciliation']['estimated_tokens'], second['reserved_tokens'])
        self.assertIsNone(rows[1].metadata_['reported_tokens'])

    async def test_missing_generation_id_ignores_owner_supplied_receipt_and_keeps_lock(self):
        model = await self.configure_openrouter()
        attempt = await self.accounting.reserve('owner', 'openrouter', model, 'x', '')
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(attempt, {'success': False, 'error': 'rate_limited'})
        self.db.commit.reset_mock()
        with patch('llm.openrouter_client.fetch_generation_usage', AsyncMock()) as fetch:
            with self.assertRaises(HTTPException) as denied:
                await self.accounting.reconcile_unknown('engagement', 'owner', attempt['id'], 'Review receipt',
                    {'generation_id': 'gen-owner-supplied', 'actual_cost': 0}, method='provider_receipt')
            fetch.assert_not_awaited()
        self.assertEqual(denied.exception.detail['code'], 'model_provider_generation_missing')
        self.assertTrue(self.session.metadata_['model_usage']['stopped'])
        self.assertNotIn('reconciliation', row.metadata_)
        self.db.commit.assert_not_awaited()

    async def test_unknown_response_cannot_downgrade_a_provider_overrun(self):
        model = await self.configure_openrouter()
        first, second = [await self.accounting.reserve('owner', 'openrouter', model, 'x', '') for _ in range(2)]
        self.db.get = AsyncMock(side_effect=[row for row in self.rows if row.decision_type == 'model_attempt'])
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(first, {'success': True, 'tokens_used': first['reserved_tokens'] + 1,
                                             'cost_microusd': 0})
        await self.accounting.settle(second, {'success': False, 'error': 'rate_limited'})
        self.assertEqual(self.session.metadata_['model_usage']['stop_reason'], 'provider_overrun')

    async def test_verified_receipt_conflict_leaves_the_original_attempt_unsettled(self):
        model = await self.configure_openrouter()
        attempt = await self.accounting.reserve('owner', 'openrouter', model, 'x', '', provider_key_id='key')
        row = next(row for row in self.rows if row.id == attempt['id'])
        self.db.get = AsyncMock(return_value=row)
        self.db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: self.session))
        await self.accounting.settle(attempt, {'success': True, 'tokens_used': 12,
                                             'provider_usage': {'id': 'gen-verified', 'model': model}})
        self.db.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [row]))
        self.db.commit.reset_mock()
        with patch.object(self.accounting, '_provider_receipt', AsyncMock(return_value=(
                ('gen-verified', model, 'key'), {'total_tokens': 0, 'cost_microusd': 0}))):
            with self.assertRaises(HTTPException) as denied:
                await self.accounting.reconcile_unknown('engagement', 'owner', attempt['id'],
                                                        'Compare recorded usage', method='provider_receipt')
        self.assertEqual(denied.exception.detail['code'], 'model_provider_receipt_mismatch')
        self.assertEqual(self.session.metadata_['model_usage']['reported_tokens'], 12)
        self.assertTrue(self.session.metadata_['model_usage']['stopped'])
        self.assertNotIn('reconciliation', row.metadata_)
        self.db.commit.assert_not_awaited()
