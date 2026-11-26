"""Default security profiles per mode, testing intensity and the Lab/CTF default model budget."""
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from pydantic import ValidationError

from memory.engagement_profiles import (BugBountyProfile, CTFProfile, PrivateLabProfile, ProfileDenied, ProfileUpdate,
                                        check_operation, preset, presets, profile_store)
from tests.support import OfflineCase
from tests.test_engagement_profiles import NOW, STATEMENT, lab, pentest, scope_for

LAB_DOCS = {'targets': ['192.168.77.20'], 'inventory': ['192.168.77.20'], 'ownership_statement': STATEMENT,
            'isolation': {'network_isolated': True, 'description': 'Libvirt isolated network'}}


class Intensity(OfflineCase):
    def test_intensity_bounds_operation_class(self):
        passive = scope_for(lab(intensity='passive', permitted_capabilities=['curl', 'nmap'], prohibited_capabilities=[],
                                limits={'max_operations_per_hour': 30, 'max_timeout_seconds': 60}))
        self.assertIsNotNone(check_operation(passive, 'curl http://192.168.77.20/', 'curl', 'orange', NOW))
        with self.assertRaises(ProfileDenied) as denied:
            check_operation(passive, 'nmap -p 80 192.168.77.20', 'nmap', 'orange', NOW)
        self.assertEqual(denied.exception.code, 'intensity_exceeded')
        standard = scope_for(lab(permitted_capabilities=['curl', 'nmap', 'sqlmap.http.boolean.v1'], prohibited_capabilities=[]))
        self.assertIsNotNone(check_operation(standard, 'nmap -p 80 192.168.77.20', 'nmap', 'orange', NOW))
        with self.assertRaises(ProfileDenied) as denied:           # exploitation class needs aggressive
            check_operation(standard, 'sqlmap -u http://192.168.77.20/?id=1', 'sqlmap.http.boolean.v1', 'red', NOW)
        self.assertEqual(denied.exception.code, 'intensity_exceeded')
        aggressive = scope_for(lab(intensity='aggressive', permitted_capabilities=['sqlmap.http.boolean.v1'], prohibited_capabilities=[]))
        self.assertIsNotNone(check_operation(aggressive, 'sqlmap -u http://192.168.77.20/?id=1', 'sqlmap.http.boolean.v1', 'red', NOW))

    def test_aggressive_only_for_isolated_kinds_and_limits_follow_intensity(self):
        with self.assertRaises(ValidationError):
            pentest(intensity='aggressive')
        with self.assertRaises(ValidationError):                     # 60/hour default exceeds passive's 30
            lab(intensity='passive')
        self.assertEqual(lab(intensity='aggressive', limits={'max_operations_per_hour': 600,
                                                             'max_timeout_seconds': 300}).intensity, 'aggressive')

    def test_profiles_stored_before_intensity_keep_their_behavior(self):
        scope = scope_for(lab(permitted_capabilities=['sqlmap.http.boolean.v1'], prohibited_capabilities=[]))
        scope['engagement_profile'].pop('intensity')
        self.assertIsNotNone(check_operation(scope, 'sqlmap -u http://192.168.77.20/?id=1', 'sqlmap.http.boolean.v1', 'red', NOW))
        scope['engagement_profile']['intensity'] = 'reckless'
        with self.assertRaises(ProfileDenied) as denied:
            check_operation(scope, 'sqlmap -u http://192.168.77.20/?id=1', 'sqlmap.http.boolean.v1', 'red', NOW)
        self.assertEqual(denied.exception.code, 'profile_invalid')


class Presets(OfflineCase):
    def test_every_preset_validates_once_documentation_is_added(self):
        docs = {'private_lab': LAB_DOCS,
                'ctf': {'targets': ['ctf.example.test'], 'challenge_name': 'Demo', 'challenge_scope': STATEMENT,
                        'rules_text': STATEMENT, 'rules_source': 'event page'},
                'authorized_pentest': {'targets': ['10.20.0.5'], 'authorization_reference': 'SOW-1',
                                       'authorized_by': 'Client', 'authorization_document_sha256': 'a' * 64,
                                       'rules_of_engagement': STATEMENT},
                'bug_bounty': {'targets': ['app.example.test'], 'program_snapshot_id': 'snap-1',
                               'testing_restrictions': STATEMENT}}
        models = {'private_lab': PrivateLabProfile, 'ctf': CTFProfile, 'bug_bounty': BugBountyProfile}
        from memory.engagement_profiles import AuthorizedPentestProfile
        models['authorized_pentest'] = AuthorizedPentestProfile
        catalog = presets()
        for kind, mode in catalog['modes'].items():
            for intensity, template in mode['profiles'].items():
                with self.subTest(kind=kind, intensity=intensity):
                    profile = models[kind].model_validate({**template, **docs[kind]})
                    self.assertEqual(profile.intensity, intensity)
        self.assertEqual(catalog['modes']['private_lab']['default_model_budget']['max_cost_microusd'], 1_000_000)
        self.assertIsNone(catalog['modes']['bug_bounty']['default_model_budget'])
        self.assertNotIn('aggressive', catalog['modes']['bug_bounty']['intensities'])

    def test_presets_never_invent_authorization(self):
        for kind in ('private_lab', 'ctf', 'authorized_pentest', 'bug_bounty'):
            template = preset(kind)
            self.assertEqual(template['targets'], [])
            with self.assertRaises(ValidationError):
                {'private_lab': PrivateLabProfile, 'ctf': CTFProfile}.get(kind, BugBountyProfile).model_validate(template)
        self.assertNotIn('subfinder.domain.passive.v1', preset('private_lab', 'aggressive')['permitted_capabilities'])
        self.assertEqual(preset('bug_bounty')['permitted_capabilities'], ['aria-http', 'curl'])
        self.assertEqual(preset('authorized_pentest')['approval'], 'sensitive')
        with self.assertRaises(ValueError):
            preset('bug_bounty', 'aggressive')


class DefaultBudget(OfflineCase):
    async def update(self, metadata, profile):
        session = SimpleNamespace(scope={'profile_required': True}, metadata_=metadata, attack_mode='lab')
        rows = []
        empty = MagicMock()
        empty.scalars.return_value.all.return_value = []
        db = SimpleNamespace(add=rows.append, commit=AsyncMock(), execute=AsyncMock(return_value=empty))
        factory = MagicMock()
        factory.return_value.__aenter__ = AsyncMock(return_value=db)
        factory.return_value.__aexit__ = AsyncMock(return_value=False)
        with patch('memory.database_models.async_session', factory), \
                patch('memory.program_policy.owned_engagement', AsyncMock(return_value=session)):
            result = await profile_store.update('sid', 'owner', ProfileUpdate(expected_revision=0, reason='Lab setup',
                                                                              profile=profile))
        return session, rows, result

    async def test_new_lab_engagement_gets_a_one_dollar_budget(self):
        session, rows, result = await self.update({}, lab())
        self.assertEqual(session.metadata_['model_limits']['max_cost_microusd'], 1_000_000)
        self.assertEqual(session.metadata_['model_budget_source'], 'profile_default')
        self.assertEqual(result['default_model_budget']['max_cost_microusd'], 1_000_000)
        self.assertIn('model_limits', [str(row.decision_type) for row in rows])

    async def test_existing_budget_is_never_replaced_and_pentest_gets_none(self):
        existing = {'model_limits': {'max_calls': 3, 'max_tokens': 10, 'max_cost_microusd': 50_000, 'tariffs': []}}
        session, _, result = await self.update(dict(existing), lab())
        self.assertEqual(session.metadata_['model_limits'], existing['model_limits'])
        self.assertIsNone(result['default_model_budget'])
        session, _, _ = await self.update({}, pentest(valid_from=NOW, valid_until=NOW + timedelta(days=4000)))
        self.assertNotIn('model_limits', session.metadata_)


class TariffRollover(OfflineCase):
    QUOTE = {'id': 'q2', 'model': 'deepseek/deepseek-v4-flash', 'microusd_per_million': 400_000}

    def test_rollover_never_accepts_a_higher_price(self):
        from api.routers.team import _roll_tariff
        approved = {'provider': 'openrouter', 'model': self.QUOTE['model'], 'microusd_per_million': 500_000, 'quote_id': 'q1'}
        metadata = {'model_limits': {'max_cost_microusd': 50_000, 'tariffs': [approved]}}
        self.assertIn('renewed', _roll_tariff(metadata, self.QUOTE))
        self.assertEqual(metadata['model_limits']['tariffs'][0]['quote_id'], 'q2')
        self.assertEqual(metadata['model_limits']['max_cost_microusd'], 50_000)
        dearer = {**self.QUOTE, 'id': 'q3', 'microusd_per_million': 900_000}
        self.assertIn('price increased', _roll_tariff(metadata, dearer))
        self.assertEqual(metadata['model_limits']['tariffs'][0]['quote_id'], 'q2')

    def test_attach_only_to_untouched_default_budget(self):
        from api.routers.team import _roll_tariff
        owner_set = {'model_limits': {'max_cost_microusd': 50_000, 'tariffs': []}}
        self.assertTrue(_roll_tariff(owner_set, self.QUOTE).startswith('not_applied'))
        default = {'model_budget_source': 'profile_default', 'model_limits': {'max_cost_microusd': 1_000_000, 'tariffs': []}}
        self.assertIn('attached', _roll_tariff(default, self.QUOTE))
        self.assertEqual(default['model_limits']['tariffs'][0]['quote_id'], 'q2')
        self.assertTrue(_roll_tariff({}, self.QUOTE).startswith('not_applied'))


class CreationDefault(DefaultBudget):
    async def test_creation_default_is_replaced_but_used_or_owner_budgets_are_not(self):
        from memory.engagement_profiles import SESSION_DEFAULT_LIMITS
        created = {'model_limits': dict(SESSION_DEFAULT_LIMITS), 'model_budget_source': 'session_default'}
        session, _, _ = await self.update(created, lab())
        self.assertEqual(session.metadata_['model_limits']['max_cost_microusd'], 1_000_000)
        legacy = {'model_limits': dict(SESSION_DEFAULT_LIMITS)}          # created before the source marker
        session, _, _ = await self.update(legacy, lab())
        self.assertEqual(session.metadata_['model_limits']['max_cost_microusd'], 1_000_000)
        used = {**created, 'model_usage': {'calls': 1, 'reserved_tokens': 9000}}
        session, _, _ = await self.update(dict(used), lab())
        self.assertEqual(session.metadata_['model_limits']['max_cost_microusd'], 500_000)
        approved = {'model_limits': dict(SESSION_DEFAULT_LIMITS), 'model_budget_approved_at': '2026-11-20T00:00:00+00:00'}
        session, _, _ = await self.update(dict(approved), lab())
        self.assertEqual(session.metadata_['model_limits']['max_cost_microusd'], 500_000)

    async def test_owner_configuration_marks_the_budget_as_owner_set(self):
        from llm.engagement_budget import ModelAccounting, ModelLimits
        session = SimpleNamespace(metadata_={'model_budget_source': 'session_default'})
        db = SimpleNamespace(add=lambda row: None, commit=AsyncMock())
        factory = MagicMock()
        factory.return_value.__aenter__ = AsyncMock(return_value=db)
        factory.return_value.__aexit__ = AsyncMock(return_value=False)
        with patch('llm.engagement_budget.async_session', factory), \
                patch('llm.engagement_budget.owned_engagement', AsyncMock(return_value=session)):
            await ModelAccounting().configure('sid', 'owner', ModelLimits(max_cost_microusd=10))
        self.assertEqual(session.metadata_['model_budget_source'], 'owner')
