"""Effective policy explanations agree with enforcement; adapter lifecycle states are evidence based."""
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from memory.engagement_profiles import ProfileDenied, apply_profile, check_capability, PrivateLabProfile, preset
from memory.policy_service import DECISIONS, REASONS, SOURCES, capability_decisions, evaluate
from security_tools.adapters import ADAPTERS, contract_digest
from security_tools.intelligence import (EXECUTION, INSTALLATION, LARGE_ADAPTERS, LIFECYCLE, RESOURCE_ENVELOPES,
                                         VALIDATION_BASELINE, readiness)
from tests.support import OfflineCase

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)


def lab_scope(intensity='standard', **changes):
    data = preset('private_lab', intensity, now=NOW)
    data.update(targets=['192.168.77.20'], inventory=['192.168.77.20'],
                ownership_statement='Owner-controlled isolated laboratory VM for authorized testing.',
                isolation={'network_isolated': True, 'description': 'aria-lab host-only network'}, **changes)
    profile = PrivateLabProfile.model_validate(data)
    return apply_profile({'targets': ['192.168.77.20']}, profile, 1, 'owner', 'acceptance')


def advertisement(*capabilities, pinned=True):
    pins = {}
    for capability in capabilities:
        baseline = VALIDATION_BASELINE[capability]
        if pinned and baseline.get('image_id'):
            pins[capability] = {'declared_version': baseline['version'], 'image_id': baseline['image_id']}
    return {'typed_adapters': {capability: 1 for capability in capabilities}, 'typed_profile_pins': pins,
            'typed_registry_sha256': contract_digest()}


def report(*capabilities, jobs=(), status='online', profile=None, pinned=True):
    return readiness(advertisement(*capabilities, pinned=pinned) if status == 'online' else None,
                     local_digest=contract_digest(), worker_status=status, jobs=jobs, profile=profile)


def accounting(reasons=(), prerequisites=()):
    return {'limits': {'max_calls': 250, 'max_tokens': 5_000_000, 'max_cost_microusd': 1_000_000},
            'usage': {'calls': 3, 'reserved_tokens': 30000, 'reserved_cost_microusd': 900},
            'configured_selection': {'provider': 'openrouter', 'model': 'deepseek/deepseek-v4-flash'},
            'admission': {'state': 'blocked' if reasons else 'undetermined', 'reasons': list(reasons),
                          'configured_provider_prerequisites': list(prerequisites),
                          'remaining': {'calls': 247, 'tokens': 4_970_000, 'cost_microusd': 999_100}},
            'application_data_policy': {'state': 'unconfigured'}}


def decisions(view):
    return {item['capability']: item for item in view['operations']}


class EffectivePolicy(OfflineCase):
    def test_lab_profile_decisions_follow_risk_intensity_and_runtime(self):
        scope = lab_scope()
        ready = report('nmap.tcp.connect.v1', 'httpx.http.probe.v1', 'nuclei.http.observe.v1', 'katana.http.crawl.v1',
                       profile=scope['engagement_profile'])
        view = evaluate(scope, {}, 'active', readiness=ready, accounting=accounting(), dispatch_count=0, now=NOW)
        ops = decisions(view)
        self.assertEqual(ops['nmap.tcp.connect.v1']['decision'], 'allowed')          # orange, Lab approves red only
        self.assertEqual(ops['nuclei.http.observe.v1']['decision'], 'approval_required')   # red risk
        self.assertEqual(ops['sqlmap.http.boolean.v1']['decision'], 'denied')         # exploit class above standard
        # The standard Lab preset omits exploit-class tools, so the permission rule denies before intensity.
        self.assertEqual([r['code'] for r in ops['sqlmap.http.boolean.v1']['reasons']], ['capability_not_permitted'])
        self.assertEqual(ops['katana.http.crawl.v1']['decision'], 'unavailable')      # installed, never validated
        self.assertIn('not_runtime_validated', [r['code'] for r in ops['katana.http.crawl.v1']['reasons']])
        self.assertEqual(ops['zap.http.passive.v1']['decision'], 'unavailable')       # not advertised by the worker
        self.assertEqual(view['model']['decision'], 'allowed')
        self.assertTrue(view['model']['subject_to_request_size'])
        self.assertEqual(sum(view['summary'].values()), len(view['operations']))

    def test_every_explanation_matches_the_enforcement_function(self):
        scopes = [lab_scope('passive'), lab_scope('standard'), lab_scope('aggressive'),
                  lab_scope(prohibited_capabilities=['httpx.http.probe.v1'],
                            permitted_capabilities=['nmap.tcp.connect.v1', 'curl']),
                  {'targets': ['192.168.77.20'], 'profile_required': True}, {'targets': ['192.168.77.20']}]
        for scope in scopes:
            for item in capability_decisions(scope, [], None, now=NOW):
                with self.subTest(profile=(scope.get('engagement_profile') or {}).get('intensity'), capability=item['capability']):
                    profile_codes = {r['code'] for r in item['reasons'] if r['source'] == 'profile'} - {'approval_required'}
                    try:
                        check_capability(scope, item['capability'], item['risk'], NOW)
                        self.assertEqual(profile_codes, set())
                    except ProfileDenied as error:
                        self.assertEqual(item['decision'], 'denied')
                        self.assertIn(error.code, profile_codes)

    def test_engagement_wide_blockers_owner_blocks_and_rate_limits(self):
        scope = {**lab_scope(), 'blocked_typed_capabilities': ['httpx.http.probe.v1']}
        ready = report('nmap.tcp.connect.v1', 'httpx.http.probe.v1')
        ops = decisions(evaluate(scope, {}, 'active', readiness=ready, accounting=accounting(), now=NOW))
        self.assertEqual([r['code'] for r in ops['httpx.http.probe.v1']['reasons']], ['blocked_by_owner'])
        hourly = scope['engagement_profile']['limits']['max_operations_per_hour']
        limited = decisions(evaluate(scope, {}, 'active', readiness=ready, accounting=accounting(),
                                     dispatch_count=hourly, now=NOW))
        self.assertIn('profile_rate_limited', [r['code'] for r in limited['nmap.tcp.connect.v1']['reasons']])
        paused = evaluate(scope, {'worker_blocked': True}, 'paused', readiness=ready, now=NOW)
        self.assertTrue(all(item['decision'] == 'denied' for item in paused['operations']))
        self.assertEqual([r['code'] for r in paused['engagement_blockers']], ['engagement_inactive', 'worker_execution_fenced'])
        self.assertEqual(paused['model']['reasons'][0]['code'], 'engagement_inactive')

    def test_program_blockers_deny_typed_adapters_but_not_single_request_http(self):
        ops = decisions(evaluate({'targets': ['app.example'], 'mode': 'bug_bounty'}, {}, 'active',
                                 readiness=report('httpx.http.probe.v1'), now=NOW))
        self.assertEqual(ops['httpx.http.probe.v1']['decision'], 'denied')
        self.assertNotIn('bug_bounty_mode', [r['code'] for r in ops['curl']['reasons']])
        self.assertNotEqual(ops['curl']['decision'], 'denied')

    def test_legacy_tools_need_the_worker_to_advertise_them(self):
        ready = {**report('nmap.tcp.connect.v1'), 'worker_tools': ['curl', 'nmap', 'nmap'], 'worker_authenticated_http': False}
        ops = decisions(evaluate(lab_scope(), {}, 'active', readiness=ready, now=NOW))
        self.assertEqual(ops['curl']['decision'], 'allowed')
        self.assertEqual([r['code'] for r in ops['searchsploit']['reasons']], ['worker_capability_unavailable'])
        self.assertEqual(ops['aria-http']['decision'], 'unavailable')
        ready['worker_authenticated_http'] = True
        self.assertEqual(decisions(evaluate(lab_scope(), {}, 'active', readiness=ready, now=NOW))['aria-http']['decision'], 'allowed')

    def test_runtime_unavailability_is_separate_from_policy(self):
        for status, code in (('not_configured', 'worker_not_configured'), ('unreachable', 'worker_unreachable')):
            ops = decisions(evaluate(lab_scope(), {}, 'active', readiness=report(status=status), now=NOW))
            with self.subTest(status=status):
                self.assertEqual(ops['nmap.tcp.connect.v1']['decision'], 'unavailable')
                self.assertEqual([r['code'] for r in ops['nmap.tcp.connect.v1']['reasons']], [code])
                self.assertEqual(ops['sqlmap.http.boolean.v1']['decision'], 'denied')   # policy wins over runtime

    def test_model_denials_carry_source_message_and_remedy(self):
        view = evaluate(lab_scope(), {}, 'active', accounting=accounting(['unknown_usage'], ['model_tariff_invalid']), now=NOW)
        self.assertEqual(view['model']['decision'], 'denied')
        codes = [r['code'] for r in view['model']['reasons']]
        self.assertEqual(codes, ['unknown_usage', 'model_tariff_invalid'])
        for item in view['model']['reasons']:
            self.assertEqual(item['source'], 'budget')
            self.assertTrue(item['message'] and item['remedy'])
        self.assertEqual(evaluate(lab_scope(), {}, 'active', accounting=None, now=NOW)['model']['reasons'][0]['code'],
                         'accounting_unavailable')

    def test_profile_defines_all_nine_controls(self):
        scope = lab_scope()
        profile = evaluate(scope, {'model_budget_source': 'profile_default'}, 'active', accounting=accounting(),
                           dispatch_count=2, now=NOW)['profile']
        for key in ('boundaries', 'capabilities', 'intensity', 'approvals', 'limits', 'data_sharing', 'budget',
                    'retention', 'expiration'):
            self.assertIn(key, profile)
        self.assertEqual(profile['state'], 'profiled')
        self.assertEqual(profile['boundaries']['targets'], ['192.168.77.20'])
        self.assertEqual(profile['approvals']['by_risk'], {'green': False, 'orange': False, 'red': True})
        self.assertEqual(profile['limits']['operations_last_hour'], 2)
        self.assertEqual(profile['data_sharing']['effective'], 'redacted_metadata')
        self.assertEqual((profile['budget']['source'], profile['budget']['max_cost_microusd']), ('profile_default', 1_000_000))
        self.assertFalse(profile['retention']['enforced'])
        self.assertIsNone(profile['expiration']['valid_until'])                     # Lab presets do not expire
        ctf = preset('ctf', now=NOW)
        self.assertGreater(datetime.fromisoformat(ctf['valid_until']), NOW)
        legacy = evaluate({'targets': ['10.0.0.5']}, {}, 'active', now=NOW)['profile']
        self.assertEqual((legacy['state'], legacy['data_sharing']['effective']), ('legacy', 'application_policy_only'))

    def test_reason_catalog_is_complete_and_well_formed(self):
        from security_tools.intelligence import readiness as _  # noqa: F401 - readiness codes must be covered
        readiness_codes = {'worker_capability_unavailable', 'not_runtime_validated', 'worker_contract_mismatch',
                           'worker_contract_unconfirmed', 'version_unpinned', 'version_drift', 'image_unpinned',
                           'image_drift', 'blocked_by_owner', 'not_permitted_by_profile', 'last_execution_failed'}
        admission_codes = {'accounting_inconsistent', 'provider_overrun', 'unknown_usage', 'accounting_stopped',
                           'call_limit', 'token_reservation_floor', 'cost_reservation_floor',
                           'model_provider_sharing_denied', 'model_provider_sharing_unavailable',
                           'profile_model_sharing_denied', 'model_tariff_missing', 'model_tariff_invalid'}
        profile_codes = {'profile_required', 'profile_invalid', 'capability_prohibited', 'capability_not_permitted',
                         'intensity_exceeded', 'outside_validity', 'outside_schedule', 'program_policy_mismatch'}
        self.assertEqual((readiness_codes | admission_codes | profile_codes) - set(REASONS), set())
        for code, (source, message, remedy) in REASONS.items():
            self.assertIn(source, SOURCES, code)
            self.assertTrue(message.endswith('.') and remedy.endswith('.'), code)
        self.assertEqual(DECISIONS, ('allowed', 'approval_required', 'denied', 'unavailable'))

    async def test_route_is_owner_bound_and_reports_the_stored_engagement(self):
        from api.auth import get_current_user
        from api.main import app
        from memory.database_models import SessionStatus
        owner = SimpleNamespace(user_id='owner', username='owner', role='user')
        app.dependency_overrides[get_current_user] = lambda: owner
        self.addCleanup(app.dependency_overrides.pop, get_current_user, None)
        session = SimpleNamespace(status=SessionStatus.ACTIVE, attack_mode='lab', metadata_={}, scope=lab_scope(),
                                  target='192.168.77.20')
        owned = AsyncMock(return_value=session)
        context = AsyncMock()
        context.__aenter__.return_value = SimpleNamespace()
        with patch('memory.program_policy.owned_engagement', owned), \
             patch('api.routers.tool_registry.owned_engagement', owned), \
             patch('memory.database_models.async_session', return_value=context), \
             patch('api.routers.tool_registry.async_session', return_value=context), \
             patch('api.routers.tool_registry.recent_jobs', AsyncMock(return_value=[])), \
             patch('memory.team_tasks.team_store.view', AsyncMock(return_value={})), \
             patch('llm.engagement_budget.model_accounting.status', AsyncMock(return_value=accounting())), \
             patch('memory.execution_authorization.recent_dispatch_count', AsyncMock(return_value=1)), \
             patch('config.settings.settings.KALI_AGENT_URL', ''):    # independent of the host's .env
            response = await self.client.get('/api/engagements/engagement/policy')
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual((body['schema'], body['session_id']), ('aria.policy.effective.v1', 'engagement'))
        self.assertEqual(body['worker_status'], 'not_configured')
        self.assertTrue(all(call.args[2] == 'owner' for call in owned.await_args_list))
        self.assertTrue(all(item['decision'] in DECISIONS for item in body['operations']))


class AdapterLifecycle(OfflineCase):
    def entries(self, view):
        return {entry['capability']: entry for entry in view['capabilities']}

    def test_python_contract_alone_is_only_registered(self):
        view = report(status='unreachable')
        self.assertEqual({entry['lifecycle'] for entry in view['capabilities']}, {'registered'})
        self.assertEqual({entry['installation'] for entry in view['capabilities']}, {'not_installed'})
        self.assertEqual(view['lifecycle_summary']['registered'], len(ADAPTERS))

    def test_installed_available_unavailable_and_execution_states(self):
        jobs = [{'job_id': 'j1', 'adapter_capability': 'httpx.http.probe.v1', 'state': 'succeeded', 'created_at': 100.0, 'exit_code': 0},
                {'job_id': 'j2', 'adapter_capability': 'httpx.http.probe.v1', 'state': 'running', 'created_at': 200.0},
                {'job_id': 'j3', 'adapter_capability': 'nmap.tcp.connect.v1', 'state': 'failed', 'created_at': 150.0, 'exit_code': 2},
                {'job_id': 'bad', 'adapter_capability': 'nmap.tcp.connect.v1', 'state': 'succeeded', 'created_at': 'x'}]
        view = self.entries(report('nmap.tcp.connect.v1', 'httpx.http.probe.v1', 'katana.http.crawl.v1', jobs=jobs))
        self.assertEqual(view['httpx.http.probe.v1']['lifecycle'], 'running')
        self.assertEqual(view['httpx.http.probe.v1']['execution']['job_id'], 'j2')
        self.assertEqual(view['nmap.tcp.connect.v1']['lifecycle'], 'available')
        self.assertEqual((view['nmap.tcp.connect.v1']['execution']['state'], view['nmap.tcp.connect.v1']['execution']['exit_code']),
                         ('failed', 2))
        self.assertEqual(view['nmap.tcp.connect.v1']['installation'], 'installed')
        self.assertEqual(view['katana.http.crawl.v1']['lifecycle'], 'unavailable')   # advertised, never validated
        self.assertEqual(view['katana.http.crawl.v1']['installation'], 'advertised')  # no pinned image identity
        self.assertEqual(view['zap.http.passive.v1']['lifecycle'], 'registered')
        self.assertEqual(view['zap.http.passive.v1']['execution']['state'], 'idle')
        for entry in view.values():
            self.assertIn(entry['lifecycle'], LIFECYCLE)
            self.assertIn(entry['installation'], INSTALLATION)
            self.assertIn(entry['execution']['state'], EXECUTION)

    def test_descriptors_mirror_the_contract_and_worker_envelopes(self):
        view = self.entries(report())
        for name, adapter in ADAPTERS.items():
            descriptor = view[adapter.capability]['descriptor']
            self.assertEqual(descriptor['timeout_seconds'], adapter.timeout)
            self.assertEqual(descriptor['input_schema'], adapter.input_model.__name__)
            self.assertTrue(set(descriptor['required_fields']) <= set(descriptor['input_fields']))
        runtime = (Path(__file__).resolve().parents[1] / 'worker' / 'runtime.py').read_text()
        large = re.search(r"get\('adapter_name'\) in \{([^}]*)\}", runtime).group(1)
        self.assertEqual({item.strip().strip("'") for item in large.split(',')}, set(LARGE_ADAPTERS))
        for envelope, flag in (('large', "'--memory=1024m' if large"), ('standard', "else '--memory=256m'")):
            self.assertIn(flag, runtime)
        self.assertIn("'--pids-limit=128' if large else '--pids-limit=64'", runtime)
        self.assertEqual(RESOURCE_ENVELOPES['large']['memory_mib'], 1024)


class AdmissionContract(OfflineCase):
    def test_profile_sharing_denial_is_a_public_admission_reason(self):
        from api.routers.mission import Admission
        admission = Admission(state='blocked', reasons=['profile_model_sharing_denied'], configured_provider_prerequisites=[],
                              remaining={'calls': 1, 'tokens': 1, 'cost_microusd': 1}, minimum_tokens=1, minimum_cost_microusd=1)
        self.assertEqual(admission.reasons, ['profile_model_sharing_denied'])
