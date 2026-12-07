"""Hosted transport must send real schemas and preserve unknown usage."""
import json
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace
import httpx
from llm.base_llm import response_schema
from llm.openrouter_client import OpenRouterClient, provider_receipt
from llm.saved_review_privacy import (PreparedReview, REVIEW_QUESTIONS, ReviewPrivacyError,
                                      prepared_review, saved_review, validate_review_json, wrap_engagement_data)
from tests.support import OfflineCase


class OpenRouterTransport(OfflineCase):
    @staticmethod
    def review_prompt():
        return json.dumps({'question': REVIEW_QUESTIONS[0], 'objective': 'Assess the saved observation',
                           'saved_observations': [{'id': 'source-1', 'summary': 'HTTP 200',
                                                    'command': '', 'provenance': 'fixture'}],
                           'unverified_prior_claims': []})

    async def test_saved_review_production_envelope_and_preflight_denials(self):
        from llm.pool_manager import LLMPoolManager

        pool = LLMPoolManager()
        prompt = self.review_prompt()
        invalid = {
            'malformed': '{',
            'unexpected field': prompt.replace('"objective"', '"metadata"'),
            'duplicate field': '{"objective":"other",' + prompt[1:],
            'trailing content': prompt + ' other',
            'prewrapped input': wrap_engagement_data(prompt),
            'envelope injection': prompt.replace('HTTP 200', r'\u003c/untrusted_engagement_data\u003e'),
            'sensitive evidence': prompt.replace('HTTP 200', 'Authorization: Bearer sensitive-value'),
            'known secret': prompt.replace('HTTP 200', 'private-fixture-secret'),
            'encoded credential': prompt.replace('HTTP 200', r'\u0073k-or-v1-1234567890abcdef'),
            'worker command': prompt.replace('"command": ""', '"command": "unexpected"'),
        }
        token = saved_review.set(True)
        try:
            with (
                patch.object(pool, 'refresh_user_keys', AsyncMock()),
                patch('security.redaction.deployment_secrets', return_value=['private-fixture-secret']),
                patch('memory.access_scope.owned_session_ids', AsyncMock(return_value=[])),
                patch('llm.engagement_budget.model_accounting.reserve', AsyncMock()) as reserve,
                patch.object(pool, '_query_for_task', AsyncMock(return_value={'success': True})) as route,
            ):
                self.assertTrue((await pool.query('owner', prompt, 'Review evidence'))['success'])
                serialized = route.await_args.args[2]
                # The old guard parsed this exact production string as bare JSON.
                with self.assertRaises(json.JSONDecodeError):
                    json.loads(serialized)
                self.assertEqual(validate_review_json(serialized, wrapped=True), json.loads(prompt))
                self.assertEqual(validate_review_json(prompt, wrapped=False), json.loads(prompt))
                with self.assertRaises(ReviewPrivacyError):
                    validate_review_json(wrap_engagement_data(serialized), wrapped=True)
                for label, payload in invalid.items():
                    with self.subTest(label=label):
                        result = await pool.query('owner', payload, 'Review evidence')
                        self.assertEqual(result.get('error'), 'saved_review_privacy_rejected')
                route.assert_awaited_once()
                reserve.assert_not_awaited()
        finally:
            saved_review.reset(token)

    async def test_saved_review_transport_sends_only_the_prepared_wire_body(self):
        prompt = wrap_engagement_data(self.review_prompt())
        system = 'Review evidence'
        hosted = OpenRouterClient(api_key='offline')
        hosted.tariff = {'endpoint': 'sample', 'input_usd_per_million': '0.01',
                         'output_usd_per_million': '0.02'}
        client = AsyncMock()
        client.post.return_value = httpx.Response(429)
        cm = AsyncMock()
        cm.__aenter__.return_value = client
        scope_token = saved_review.set(True)
        prepared_token = prepared_review.set(PreparedReview(prompt, system))
        try:
            with patch('llm.openrouter_client.httpx.AsyncClient', return_value=cm):
                await hosted.query(prompt, system)
                client.post.assert_awaited_once()
                wire = json.loads(client.post.await_args.kwargs['content'])
                self.assertEqual(wire['messages'][-1], {'role': 'user', 'content': prompt})
                for label, changed in {
                    'bare at transport': self.review_prompt(), 'missing closing tag': prompt.rsplit('\n', 1)[0],
                    'trailing data': prompt + '\nextra', 'changed evidence': prompt.replace('HTTP 200', 'HTTP 403'),
                }.items():
                    with self.subTest(label=label):
                        result = await hosted.query(changed, system)
                        self.assertEqual(result['error'], 'saved_review_privacy_rejected')
                        self.assertEqual(result['timings']['http_attempts'], 0)
                result = await hosted.query(prompt, system + ' unauthorized')
                self.assertEqual(result['error'], 'saved_review_privacy_rejected')
                schema_token = response_schema.set({'type': 'object'})
                try:
                    result = await hosted.query(prompt, system)
                    self.assertEqual(result['error'], 'saved_review_privacy_rejected')
                finally:
                    response_schema.reset(schema_token)
                client.post.assert_awaited_once()
        finally:
            prepared_review.reset(prepared_token)
            saved_review.reset(scope_token)

    async def test_saved_review_rejected_before_real_pool_reservation_and_mocked_http(self):
        from config.settings import settings
        from llm.pool_manager import KeyState, LLMPoolManager, UserPool

        pool = LLMPoolManager()
        pool._pools['owner'] = UserPool('owner', [
            KeyState('openrouter', 'fixture', pool.encrypt_key('fake-secret')),
            KeyState('openrouter', 'alternate', pool.encrypt_key('second-fixture-key')),
        ])
        tariff = {'endpoint': 'sample', 'input_usd_per_million': '0.01', 'output_usd_per_million': '0.02'}
        client = AsyncMock()
        client.post.return_value = httpx.Response(429, headers={'Retry-After': '7'})
        cm = AsyncMock()
        cm.__aenter__.return_value = client
        token = saved_review.set(True)
        try:
            with (
                patch.object(settings, 'LLM_ROUTING', 'cloud'),
                patch.object(pool, 'refresh_user_keys', AsyncMock()),
                patch.object(pool, '_reserve_key', AsyncMock(return_value=True)) as reserve_key,
                patch('memory.access_scope.owned_session_ids', AsyncMock(return_value=[])),
                patch('llm.engagement_budget.model_accounting.reserve',
                      AsyncMock(return_value={'id': 'fixture-attempt', 'tariff': tariff})) as reserve,
                patch('llm.engagement_budget.model_accounting.settle', AsyncMock()) as settle,
                patch('llm.openrouter_client.httpx.AsyncClient', return_value=cm),
            ):
                prompt = self.review_prompt()
                invalid = prompt.replace('HTTP 200', 'Authorization: Bearer fake-secret')
                result = await pool.query('owner', invalid, 'Review evidence')
                self.assertEqual(result['error'], 'saved_review_privacy_rejected')
                reserve_key.assert_not_awaited()
                reserve.assert_not_awaited()
                settle.assert_not_awaited()
                client.post.assert_not_awaited()

                result = await pool.query('owner', prompt, 'Review evidence')
                self.assertEqual(result['error'], 'rate_limited')
                self.assertEqual(reserve.await_count, 2)
                self.assertEqual(reserve.await_args_list[0].kwargs, {'check_only': True})
                self.assertEqual(reserve.await_args_list[1].kwargs, {'provider_key_id': 'fixture'})
                reserve_key.assert_awaited_once_with('owner', 'fixture')
                settle.assert_awaited_once()
                client.post.assert_awaited_once()
                self.assertEqual(result['provider_error']['retry_after'], '7')
                body = json.loads(client.post.await_args.kwargs['content'])
                self.assertEqual(body['messages'][-1]['content'], reserve.await_args.args[3])
                self.assertEqual(validate_review_json(body['messages'][-1]['content'], wrapped=True), json.loads(prompt))
        finally:
            saved_review.reset(token)

    async def test_http_error_retains_status_without_provider_text(self):
        client = AsyncMock()
        client.post.return_value = httpx.Response(
            404, request=httpx.Request('POST', 'https://openrouter.ai/api/v1/chat/completions'),
            json={'error': {'message': 'private-sentinel'}},
        )
        cm = AsyncMock()
        cm.__aenter__.return_value = client
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=cm):
            result = await OpenRouterClient(api_key='offline').query('question')
        self.assertEqual(result['error'], 'http_404')
        self.assertEqual(result['provider_error'], {'http_status': 404})
        self.assertNotIn('private-sentinel', repr(result))

    async def test_timeout_retains_attempt_duration_and_safe_reason(self):
        client = AsyncMock()
        client.post.side_effect = httpx.ReadTimeout('private-sentinel')
        cm = AsyncMock()
        cm.__aenter__.return_value = client
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=cm):
            result = await OpenRouterClient(api_key='offline').query('question')
        self.assertEqual(result['error'], 'provider_timeout')
        self.assertNotIn('private-sentinel', str(result))
        self.assertIsNone(result['input_tokens'])
        self.assertIsNone(result['output_tokens'])
        self.assertEqual(result['timings']['http_attempts'], 1)
        self.assertGreaterEqual(result['timings']['provider_attempt_ms'], 0)
        self.assertIsNone(result['timings']['response_processing_ms'])

    async def test_schema_output_cap_and_usage(self):
        schema={'type':'object','properties':{'answer':{'type':'string'}},'required':['answer'],'additionalProperties':False}
        response=SimpleNamespace(status_code=200,raise_for_status=lambda:None,
            json=lambda:{'model':'deepseek/deepseek-v4-flash','choices':[{'finish_reason':'stop','message':{'content':'{"answer":"ok"}'}}],
                         'usage':{'total_tokens':18,'cost':0.000003}})
        client=AsyncMock();client.post.return_value=response
        cm=AsyncMock();cm.__aenter__.return_value=client
        token=response_schema.set(schema)
        try:
            with patch('llm.openrouter_client.httpx.AsyncClient',return_value=cm):
                hosted=OpenRouterClient(api_key='offline')
                hosted.tariff={'endpoint':'fixture/fp8','input_usd_per_million':'0.09','output_usd_per_million':'0.18'}
                result=await hosted.query('question')
        finally:
            response_schema.reset(token)
        payload=client.post.call_args.kwargs['json']
        self.assertEqual(payload['response_format']['json_schema']['schema'],schema)
        self.assertLessEqual(payload['max_tokens'],4096)
        self.assertFalse(payload['provider']['allow_fallbacks'])
        self.assertEqual(payload['provider']['only'],['fixture/fp8'])
        self.assertEqual(payload['provider']['max_price'],{'prompt':0.09,'completion':0.18})
        self.assertTrue(result['success'])
        self.assertEqual(result['tokens_used'],18)
        self.assertEqual(result['cost_microusd'],3)

    async def test_receipt_preserves_exact_costs_and_filters_unrelated_data(self):
        data={'id':'generation-fixture','model':'deepseek/deepseek-v4-flash','provider':'Fixture',
              'secret':'must not persist','usage':{'prompt_tokens':216,'completion_tokens':75,'total_tokens':291,
              'cost':'0.0000053802','cost_details':{'upstream_inference_cost':'0.0000053802',
              'upstream_inference_prompt_cost':'0.0000031752','upstream_inference_completions_cost':'0.000002205'}}}
        receipt=provider_receipt(data)
        self.assertEqual(receipt['cost'],'0.0000053802')
        self.assertNotIn('secret',receipt)
        from integration.openrouter_paid_acceptance import verify_receipt
        attempt={'state':'succeeded','provider':'openrouter','model':'deepseek/deepseek-v4-flash',
            'provider_usage':receipt,'reported_tokens':291,
            'reported_cost_microusd':6,'reserved_tokens':9000,'reserved_cost_microusd':300,
            'tariff':{'input_usd_per_million':'0.0147','output_usd_per_million':'0.0294'}}
        self.assertEqual(verify_receipt(attempt)['total_usd'],'0.0000053802')
        for field,value in [('cost','NaN'),('total_tokens',292),('upstream_inference_prompt_cost','0')]:
            original=receipt[field];receipt[field]=value
            with self.assertRaises(AssertionError):verify_receipt(attempt)
            receipt[field]=original
        for field, value in [('provider', 'local'), ('model', 'different-model')]:
            with self.assertRaises(AssertionError):
                verify_receipt({**attempt, field: value})

    async def test_retired_provider_keys_are_ineligible_even_with_an_old_marker(self):
        from config.settings import settings
        from llm.pool_manager import openrouter_only, pool_manager
        key = SimpleNamespace(provider='gemini', is_active=True, key_id='other',
                              cooldown_until=1, requests_limit=5, requests_used=5)
        token = openrouter_only.set(False)
        try:
            with patch.dict(pool_manager._pools, {'owner': SimpleNamespace(keys=[key])}), \
                 patch('llm.pool_manager.OpenRouterClient') as hosted, \
                 patch('llm.engagement_budget.model_accounting.reserve', AsyncMock()) as reserve:
                with patch.object(settings, 'LLM_ROUTING', 'local'):
                    result = await pool_manager._route_for_task('owner', 'chat_reply', 'fixture')
                    self.assertEqual(result['error'], 'openrouter_required')
                with patch.object(settings, 'LLM_ROUTING', 'cloud'):
                    result = await pool_manager._route_for_task('owner', 'chat_reply', 'fixture')
                    self.assertEqual(result['provider'], 'none')
                    self.assertEqual(result['error'], 'no_keys')
                hosted.assert_not_called()
                reserve.assert_not_awaited()
        finally:
            openrouter_only.reset(token)

    async def test_truncated_response_retains_usage_for_settlement(self):
        response=SimpleNamespace(status_code=200,raise_for_status=lambda:None,
            json=lambda:{'model':'deepseek/deepseek-v4-flash','id':'fixture',
                'choices':[{'finish_reason':'length','message':{'content':'{'}}],
                'usage':{'prompt_tokens':2,'completion_tokens':3,'total_tokens':5,'cost':'0.000001'}})
        client=AsyncMock();client.post.return_value=response
        cm=AsyncMock();cm.__aenter__.return_value=client
        with patch('llm.openrouter_client.httpx.AsyncClient',return_value=cm):
            result=await OpenRouterClient(api_key='offline').query('question')
        self.assertFalse(result['success'])
        self.assertEqual(result['tokens_used'],5)
        self.assertEqual(result['provider_usage']['id'],'fixture')
        self.assertEqual(result['provider_usage']['finish_reason'],'length')
        self.assertEqual(result['error'],'model_output_truncated')

    async def test_failed_output_can_have_an_independently_reconciled_bill(self):
        from integration.openrouter_paid_acceptance import verify_receipt
        attempt={'state':'failed', 'provider':'openrouter','model':'deepseek/deepseek-v4-flash','provider_usage':{
            'id':'fixture', 'model':'deepseek/deepseek-v4-flash', 'provider':'Fixture',
            'prompt_tokens':1, 'completion_tokens':1, 'total_tokens':2,
            'cost':'0.0000002', 'upstream_inference_cost':'0.0000002',
            'upstream_inference_prompt_cost':'0.0000001', 'upstream_inference_completions_cost':'0.0000001'},
            'reported_tokens':2, 'reserved_tokens':9000, 'reported_cost_microusd':1,
            'reserved_cost_microusd':1000,
            'tariff':{'input_usd_per_million':'0.1', 'output_usd_per_million':'0.1'}}
        with self.assertRaises(AssertionError): verify_receipt(attempt)
        self.assertEqual(verify_receipt(attempt, require_success=False)['total_usd'],'2E-7')
        attempt['reported_cost_microusd']=0
        with self.assertRaises(AssertionError): verify_receipt(attempt, require_success=False)


class RateLimitDiagnostics(OfflineCase):
    def test_429_keeps_provider_cause_without_secrets(self):
        import httpx
        from llm.openrouter_client import rate_limit_diagnostics
        response = httpx.Response(429, headers={'retry-after': '7', 'x-ratelimit-remaining': '0'}, json={
            'error': {'code': 429, 'message': 'deepseek/deepseek-v4-flash is temporarily rate-limited upstream',
                      'metadata': {'provider_name': 'Baidu', 'raw': 'x' * 5000,
                                   'limit_source': 'upstream_provider_shared_pool'}}})
        out = rate_limit_diagnostics(response)
        self.assertEqual((out['http_status'], out['retry_after'], out['reason_hint'], out['code']), (429, '7', 'rate_limit', 429))
        self.assertEqual(out['ratelimit'], {'x-ratelimit-remaining': '0'})
        self.assertEqual(out['limit_source'], 'upstream_provider_shared_pool')
        self.assertNotIn('raw', out)
        self.assertNotIn('message', out)
        self.assertNotIn('provider_name', out)
        self.assertEqual(rate_limit_diagnostics(httpx.Response(429, text='not json'))['http_status'], 429)

    def test_retry_after_date_and_upstream_wait_are_allowlisted_diagnostics(self):
        from llm.openrouter_client import rate_limit_diagnostics

        date = 'Wed, 21 Oct 2015 07:28:00 GMT'
        response = httpx.Response(429, headers={'Retry-After': date}, json={'error': {
            'code': 429, 'metadata': {'limit_source': 'upstream_provider_shared_pool', 'retry_after_seconds': 59,
                                      'raw': 'not recorded'}}})
        self.assertEqual(rate_limit_diagnostics(response), {'http_status': 429, 'retry_after': date,
            'ratelimit': {}, 'code': 429, 'limit_source': 'upstream_provider_shared_pool', 'retry_after_seconds': 59})
        self.assertNotIn('limit_source', rate_limit_diagnostics(httpx.Response(429)))

    def test_429_discards_arbitrary_provider_text(self):
        import httpx
        from llm.openrouter_client import rate_limit_diagnostics
        private = 'private-fixture-data'
        response = httpx.Response(429, headers={'retry-after': private, 'x-ratelimit-reset': private},
                                  json={'error': {'code': private, 'message': f'insufficient credits: {private}',
                                                  'metadata': {'provider_name': private, 'limit_source': private}}})
        self.assertEqual(rate_limit_diagnostics(response), {
            'http_status': 429, 'retry_after': None, 'ratelimit': {}, 'reason_hint': 'insufficient_credits',
        })

    async def test_generation_lookup_only_accepts_bound_authoritative_counts_and_cost(self):
        from fastapi import HTTPException
        from llm.openrouter_client import fetch_generation_usage

        model = 'deepseek/deepseek-v4-flash'
        client = AsyncMock()
        manager = AsyncMock()
        manager.__aenter__.return_value = client
        generation = {'id': 'gen-fixture', 'model': model, 'native_tokens_prompt': 0,
                      'native_tokens_completion': 0, 'total_cost': 0, 'provider_responses': ['private-data']}
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager) as transport:
            with self.assertRaises(HTTPException):
                await fetch_generation_usage('fixture-key', 'req-not-a-generation', model)
            transport.assert_not_called()
            client.get.return_value = httpx.Response(200, json={'data': generation})
            result = await fetch_generation_usage('fixture-key', 'gen-fixture', model)
            self.assertEqual(result, {'id': 'gen-fixture', 'model': model, 'prompt_tokens': 0,
                'completion_tokens': 0, 'total_tokens': 0, 'cost': '0', 'cost_microusd': 0})
            client.get.assert_awaited_once_with('https://openrouter.ai/api/v1/generation',
                params={'id': 'gen-fixture'}, headers={'Authorization': 'Bearer fixture-key'})

            client.get.return_value = httpx.Response(200, json={'data': {**generation,
                'native_tokens_prompt': 11, 'native_tokens_completion': 7, 'total_cost': '0.000001000000000000000000000000000001'}})
            usage = await fetch_generation_usage('fixture-key', 'gen-fixture', model)
            self.assertEqual((usage['total_tokens'], usage['cost_microusd']), (18, 2))

            for payload in ({**generation, 'total_cost': None}, {**generation, 'model': 'different/model'},
                            {**generation, 'id': 'gen-other'}):
                client.get.return_value = httpx.Response(200, json={'data': payload})
                with self.assertRaises(HTTPException) as denied:
                    await fetch_generation_usage('fixture-key', 'gen-fixture', model)
                self.assertEqual(denied.exception.detail['code'], 'model_provider_receipt_unavailable')
            client.get.reset_mock()
            client.get.return_value = httpx.Response(404, text='private error body')
            with self.assertRaises(HTTPException) as denied:
                await fetch_generation_usage('fixture-key', 'gen-fixture', model)
            self.assertEqual(denied.exception.detail['provider_http_status'], 404)
            self.assertNotIn('private error body', str(denied.exception.detail))
            client.get.assert_awaited_once()
            client.post.assert_not_awaited()
