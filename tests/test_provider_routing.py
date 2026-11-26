"""Approved OpenRouter route sets, canonical model identifiers and failure origins (offline)."""
import json
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from llm.openrouter_client import OpenRouterClient, fetch_generation_usage
from llm.openrouter_routing import model_aliases, provider_preferences, route
from llm.planner_errors import ORIGINS, failure_origin
from llm.provider_tariffs import checked_quote, select_quote
from llm.saved_review_privacy import PreparedReview, prepared_review, saved_review, wrap_engagement_data
from tests.support import OfflineCase

MODEL = 'deepseek/deepseek-v4-flash'
PARAMS = ['response_format', 'structured_outputs', 'temperature', 'max_tokens']


def endpoint(tag, prompt, completion, **extra):
    return {'tag': tag, 'status': 0, 'supported_parameters': list(PARAMS),
            'pricing': {'prompt': prompt, 'completion': completion}, **extra}


def market(*endpoints, canonical='deepseek/deepseek-v4-flash-20260423'):
    entry = {'id': MODEL, 'supported_parameters': ['response_format', 'structured_outputs']}
    if canonical is not None:
        entry['canonical_slug'] = canonical
    return MODEL, [entry], {'id': MODEL, 'endpoints': list(endpoints)}


# Public prices observed for this model on 2026-11-26 (USD per token).
OBSERVED = (
    endpoint('baidu/fp8', '0.00000014', '0.00000028'),
    endpoint('fireworks', '0.00000007', '0.00000014'),
    endpoint('deepinfra/fp8/flex', '0.000000072', '0.000000144'),
    endpoint('streamlake/fp8', '0.0000000826', '0.0000001652'),
    endpoint('deepinfra/fp8', '0.00000009', '0.00000018'),
    endpoint('wafer/mxfp4', '0.00000012', '0.00000017'),
    endpoint('relace/fp4', '0.00000005', '0.00000045', supported_parameters=['temperature', 'max_tokens']),
)


def response(model, content='{"ok": true}', reason='stop'):
    return httpx.Response(200, request=httpx.Request('POST', 'https://openrouter.ai/api/v1/chat/completions'), json={'id': 'gen-fixture', 'model': model, 'provider': 'Fireworks',
                                     'usage': {'prompt_tokens': 10, 'completion_tokens': 4, 'total_tokens': 14,
                                               'cost': '0.0000013'},
                                     'choices': [{'finish_reason': reason, 'message': {'content': content}}]})


class RouteSets(OfflineCase):
    def test_route_keeps_cheapest_first_and_bounds_every_price(self):
        quote = select_quote(*market(*OBSERVED), route_size=4, price_factor='1.5')
        self.assertEqual(quote['endpoint'], 'fireworks')
        # relace/fp4 lacks structured outputs; wafer's input price exceeds 1.5x the cheapest input price.
        self.assertEqual(quote['endpoints'], ['fireworks', 'deepinfra/fp8/flex', 'streamlake/fp8', 'deepinfra/fp8'])
        self.assertEqual(Decimal(quote['input_usd_per_million']), Decimal('0.09'))
        self.assertEqual(Decimal(quote['output_usd_per_million']), Decimal('0.18'))
        self.assertEqual(quote['microusd_per_million'], 180000)       # covers every endpoint in the route
        for price in quote['endpoint_prices']:
            self.assertLessEqual(Decimal(price['input_usd_per_million']), Decimal(quote['input_usd_per_million']))
            self.assertLessEqual(Decimal(price['output_usd_per_million']), Decimal(quote['output_usd_per_million']))
        self.assertEqual(quote['canonical_slug'], 'deepseek/deepseek-v4-flash-20260423')

    def test_single_endpoint_setting_reproduces_the_original_pin(self):
        quote = select_quote(*market(*OBSERVED), route_size=1)
        self.assertEqual((quote['endpoint'], quote['endpoints']), ('fireworks', ['fireworks']))
        self.assertEqual(quote['microusd_per_million'], 140000)
        self.assertEqual(provider_preferences(quote), {
            'allow_fallbacks': False, 'require_parameters': True, 'only': ['fireworks'],
            'max_price': {'prompt': 0.07, 'completion': 0.14}})

    def test_factor_one_admits_only_equal_or_cheaper_prices_and_bad_factors_fail(self):
        quote = select_quote(*market(endpoint('a', '0.0000001', '0.0000002'), endpoint('b', '0.0000001', '0.0000002'),
                                     endpoint('c', '0.00000011', '0.0000002')), route_size=8, price_factor=1)
        self.assertEqual(quote['endpoints'], ['a', 'b'])
        for factor in ('0.5', '3.5', 'NaN'):
            with self.subTest(factor=factor), self.assertRaises(HTTPException):
                select_quote(*market(*OBSERVED), price_factor=factor)

    def test_canonical_slug_is_recorded_only_inside_the_vendor_namespace(self):
        self.assertNotIn('canonical_slug', select_quote(*market(*OBSERVED, canonical='other/model-20260423')))
        self.assertNotIn('canonical_slug', select_quote(*market(*OBSERVED, canonical=None)))
        self.assertNotIn('canonical_slug', select_quote(*market(*OBSERVED, canonical='deepseek/Bad Slug')))

    def test_route_validation_rejects_tampered_quotes(self):
        quote = select_quote(*market(*OBSERVED), route_size=3)
        for tampered in ({**quote, 'endpoints': []}, {**quote, 'endpoints': ['other', 'fireworks']},
                         {**quote, 'endpoints': ['fireworks', 'fireworks']}, {**quote, 'endpoints': 'fireworks'},
                         {**quote, 'endpoints': ['fireworks'] + [f'x{i}' for i in range(8)]}):
            with self.subTest(endpoints=tampered['endpoints']), self.assertRaises(ValueError):
                route(tampered)
        legacy = {key: value for key, value in quote.items() if key != 'endpoints'}
        self.assertEqual(route(legacy), ['fireworks'])

    def test_approval_still_binds_the_route_ceiling(self):
        quote = select_quote(*market(*OBSERVED), route_size=4)
        tariff = SimpleNamespace(model=MODEL, provider='openrouter', quote_id=quote['id'],
                                 microusd_per_million=quote['microusd_per_million'])
        self.assertEqual(checked_quote({'model_tariffs': {MODEL: quote}}, tariff)['endpoints'], quote['endpoints'])
        tariff.microusd_per_million = 140000          # the cheapest endpoint's rate does not cover the route
        with self.assertRaises(HTTPException):
            checked_quote({'model_tariffs': {MODEL: quote}}, tariff)


class ClientRouting(OfflineCase):
    def hosted_client(self, tariff, reply):
        hosted = OpenRouterClient(api_key='offline', model=MODEL)
        hosted.tariff = tariff
        transport = AsyncMock()
        transport.post.return_value = reply
        manager = AsyncMock()
        manager.__aenter__.return_value = transport
        return hosted, transport, manager

    async def test_route_set_is_sent_in_order_and_never_beyond_the_ceiling(self):
        quote = select_quote(*market(*OBSERVED), route_size=4)
        hosted, transport, manager = self.hosted_client(quote, response(MODEL))
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
            result = await hosted.query('prompt', 'system')
        self.assertTrue(result['success'])
        provider = transport.post.await_args.kwargs['json']['provider']
        self.assertEqual(provider['order'], quote['endpoints'])
        self.assertEqual(provider['only'], quote['endpoints'])
        self.assertIs(provider['allow_fallbacks'], False)
        self.assertEqual(provider['max_price'], {'prompt': 0.09, 'completion': 0.18})

    async def test_versioned_canonical_model_is_accepted_and_other_models_are_not(self):
        quote = select_quote(*market(*OBSERVED))
        for reported, accepted in ((MODEL, True), ('deepseek/deepseek-v4-flash-20260423', True),
                                   ('deepseek/deepseek-v4-pro-20260423', False), ('other/model', False)):
            hosted, _, manager = self.hosted_client(quote, response(reported))
            with self.subTest(reported=reported), patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
                result = await hosted.query('prompt')
                self.assertEqual(result['success'], accepted)
                if not accepted:
                    self.assertEqual(result['error'], 'provider_model_mismatch')
                self.assertEqual(result['provider_usage']['model'], reported)   # usage is retained either way
        # Without a quote naming the canonical slug, only the exact identifier is accepted.
        hosted, _, manager = self.hosted_client({**quote, 'canonical_slug': None}, response('deepseek/deepseek-v4-flash-20260423'))
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
            self.assertEqual((await hosted.query('prompt'))['error'], 'provider_model_mismatch')

    async def test_malformed_route_fails_closed_before_any_request(self):
        quote = select_quote(*market(*OBSERVED))
        hosted, transport, manager = self.hosted_client({**quote, 'endpoints': ['elsewhere']}, response(MODEL))
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
            result = await hosted.query('prompt')
        self.assertEqual(result['error'], 'provider_route_invalid')
        self.assertEqual(result['timings']['http_attempts'], 0)
        transport.post.assert_not_awaited()

    async def test_saved_review_wire_body_accepts_exactly_the_route_preferences(self):
        from tests.test_openrouter_transport import OpenRouterTransport
        prompt = wrap_engagement_data(OpenRouterTransport.review_prompt())
        quote = select_quote(*market(*OBSERVED), route_size=3)
        hosted, transport, manager = self.hosted_client(quote, httpx.Response(429))
        scope, prepared = saved_review.set(True), prepared_review.set(PreparedReview(prompt, 'Review evidence'))
        try:
            with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
                result = await hosted.query(prompt, 'Review evidence')
            self.assertEqual(result['error'], 'rate_limited')
            wire = json.loads(transport.post.await_args.kwargs['content'])
            self.assertEqual(wire['provider']['order'], quote['endpoints'])
            with self.assertRaises(ValueError):
                PreparedReview(prompt, 'Review evidence').wire_body(
                    {**wire, 'provider': {**wire['provider'], 'allow_fallbacks': True}},
                    url=hosted.base_url, model=MODEL, tariff=quote)
        finally:
            prepared_review.reset(prepared)
            saved_review.reset(scope)

    async def test_generation_lookup_accepts_only_the_recorded_aliases(self):
        quote = select_quote(*market(*OBSERVED))
        generation = {'id': 'gen-fixture', 'model': 'deepseek/deepseek-v4-flash-20260423', 'native_tokens_prompt': 3,
                      'native_tokens_completion': 2, 'total_cost': '0.000001'}
        transport, manager = AsyncMock(), AsyncMock()
        manager.__aenter__.return_value = transport
        transport.get.return_value = httpx.Response(200, json={'data': generation})
        with patch('llm.openrouter_client.httpx.AsyncClient', return_value=manager):
            with self.assertRaises(HTTPException):
                await fetch_generation_usage('fixture-key', 'gen-fixture', MODEL)
            usage = await fetch_generation_usage('fixture-key', 'gen-fixture', MODEL, model_aliases(MODEL, quote))
        self.assertEqual((usage['model'], usage['total_tokens'], usage['cost_microusd']), (MODEL, 5, 1))

    def test_alias_requires_the_quote_for_the_same_model(self):
        quote = select_quote(*market(*OBSERVED))
        self.assertEqual(model_aliases(MODEL, None), {MODEL})
        self.assertEqual(model_aliases(MODEL, {**quote, 'model': 'deepseek/deepseek-v4-pro'}), {MODEL})
        self.assertIn('deepseek/deepseek-v4-flash-20260423', model_aliases(MODEL, quote))


class FailureOrigins(OfflineCase):
    def test_every_public_code_has_one_origin(self):
        expected = {'rate_limited': 'provider', 'provider_timeout': 'provider', 'http_503': 'provider',
                    'http_402': 'provider', 'http_401': 'configuration', 'http_404': 'configuration',
                    'http_400': 'application', 'http_422': 'application', 'model_tariff_invalid': 'configuration',
                    'provider_route_invalid': 'configuration', 'model_budget_exhausted': 'budget',
                    'model_accounting_inconsistent': 'budget', 'model_provider_sharing_denied': 'policy',
                    'malformed_model_output': 'model_output', 'provider_model_mismatch': 'provider'}
        for code, origin in expected.items():
            with self.subTest(code=code):
                self.assertEqual(failure_origin(code), origin)
                self.assertIn(origin, ORIGINS)
        for code in (None, '', 'http_200', 'something_else', 42):
            self.assertIsNone(failure_origin(code))

    def test_public_attempt_view_reports_origin_and_reconciles_canonical_receipts(self):
        from api.routers.mission import ATTEMPT_ERRORS, public_model_attempt
        from llm.planner_errors import _BY_CODE
        unclassified = {code for code in ATTEMPT_ERRORS if failure_origin(code) is None}
        self.assertEqual(unclassified, set(), 'every public attempt error needs an origin')
        quote = select_quote(*market(*OBSERVED))
        record = {'id': 'attempt-1', 'session_id': 's', 'provider': 'openrouter', 'model': MODEL, 'state': 'failed',
                  'error_code': 'rate_limited', 'tariff': quote, 'timings': {},
                  'provider_usage': {'id': 'gen-a', 'model': 'deepseek/deepseek-v4-flash-20260423', 'cost': '0.000001'},
                  'reported_tokens': 5, 'reported_cost_microusd': 1,
                  'reconciliation': {'attempt_id': 'attempt-1', 'basis': 'provider_receipt',
                                     'confirmed_tokens': 5, 'confirmed_cost_microusd': 1,
                                     'provider_receipt': {'id': 'gen-a', 'model': MODEL, 'cost': '0.000001',
                                                          'total_tokens': 5, 'cost_microusd': 1}}}
        from llm.engagement_budget import PROVIDER_SETTLEMENT_BASIS
        record['reconciliation']['basis'] = PROVIDER_SETTLEMENT_BASIS
        view = public_model_attempt('s', record)
        self.assertEqual(view.error_origin, 'provider')
        self.assertEqual(view.provider_reported_model, 'deepseek/deepseek-v4-flash-20260423')
        self.assertIsNotNone(view.reconciliation)
        self.assertEqual(view.reconciliation.method, 'provider_receipt')
        self.assertTrue(_BY_CODE)
