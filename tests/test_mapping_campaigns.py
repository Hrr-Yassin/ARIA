"""Chained mapping campaigns: explicit opt-in, bounded, inside the owner's schedule. Offline."""
import unittest
from datetime import timedelta
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from api.auth import TokenData, get_current_user
from api.main import app
from api.routers.pentest import CampaignStartRequest
from memory import campaign_store as campaigns
from memory.campaign_store import CampaignBudget, CampaignValidationError
from memory.campaign_observability import EVENT_TYPES
from orchestrator.campaign_supervisor import CampaignSupervisor
from tests.support import OfflineCase
from tests.test_campaigns import MONDAY, SESSION, FakeEngine, MemoryCampaignStore, context_for, make_spec


class ChainTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = MONDAY + timedelta(hours=1)
        self.store = MemoryCampaignStore(clock=lambda: self.now)
        self.engine = FakeEngine()
        self.preflight = AsyncMock(return_value={'ready': True})
        self.capabilities = AsyncMock(return_value={'tools': ['curl']})
        self.supervisor = CampaignSupervisor(
            store=self.store, engine=self.engine, context_loader=self._context, capabilities=self.capabilities,
            planner_preflight=self.preflight, worker_resume=AsyncMock(), clock=lambda: self.now)

    async def _context(self, owner_id, session_id):
        return context_for(await self.store.latest_for_session(session_id))

    async def create(self, max_runs, goal='web_mapping'):
        spec = make_spec().model_copy(update={'goal': goal, 'budget': CampaignBudget(max_runs=max_runs)})
        row = await self.store.create(spec)
        row['next_action_at'] = campaigns.utc_naive(self.now)
        self.store.rows[row['id']] = row
        return row['id']

    async def run_once(self, successful=12, code='step_budget_exhausted', state='blocked'):
        """Start the due run, then let it end."""
        await self.supervisor.tick(self.now)
        self.now += timedelta(seconds=5)
        self.engine.status.update(active=False, run_state=state, reason_code=code, reason='ended',
                                  steps_taken=12, successful_steps=successful)
        await self.supervisor.tick(self.now)

    def starts(self):
        return [call for call in self.engine.calls if call[0] == 'start']

    async def test_runs_chain_to_the_owner_budget_and_then_stop(self):
        campaign = await self.create(3)
        for expected in (1, 2):
            await self.run_once()
            row = await self.store.get(campaign)
            self.assertEqual((row['state'], row['has_started'], row['reason_code'], row['usage']['runs_completed']),
                             ('scheduled', False, 'mapping_continues', expected))
            self.assertEqual((row['usage']['last_steps'], row['usage']['last_successful_steps']), (0, 0))
            self.assertIsNone(row['usage']['active_since'])
            self.assertNotIn(SESSION, self.store.bound)
            self.now += timedelta(seconds=5)
        await self.run_once()
        row = await self.store.get(campaign)
        self.assertEqual((row['state'], row['reason_code']), ('failed', 'step_budget_exhausted'))
        self.assertEqual(len(self.starts()), 3)
        self.assertEqual({call[1]['max_steps'] for call in self.starts()}, {12})
        self.assertFalse([call for call in self.engine.calls if call[0] == 'restore'])

    async def test_one_run_is_the_default_and_keeps_the_original_behavior(self):
        self.assertEqual(CampaignBudget().max_runs, 1)
        campaign = await self.create(1)
        await self.run_once()
        self.assertEqual((await self.store.get(campaign))['state'], 'failed')
        self.assertEqual(len(self.starts()), 1)

    async def test_a_chained_run_that_completes_ends_the_campaign(self):
        campaign = await self.create(5)
        await self.run_once()
        await self.run_once(successful=4, code='required_observations_completed', state='completed')
        self.assertEqual((await self.store.get(campaign))['state'], 'completed')

    async def test_no_progress_other_goals_and_other_reasons_never_chain(self):
        for goal, code, successful in (('web_mapping', 'step_budget_exhausted', 0), ('web_mapping', 'human_rejected', 5),
                                       ('web_mapping', 'target_unreachable', 5), ('discovery', 'step_budget_exhausted', 5),
                                       ('web_mapping', 'scope_changed', 5)):
            with self.subTest(goal=goal, code=code):
                self.setUp()
                self.capabilities.return_value = {'tools': ['curl', 'nmap']}
                campaign = await self.create(5, goal)
                await self.run_once(successful=successful, code=code)
                row = await self.store.get(campaign)
                self.assertEqual((row['state'], row['reason_code']), ('failed', code))

    async def test_chaining_waits_for_the_next_window(self):
        campaign = await self.create(3)
        self.now = MONDAY.replace(hour=16, minute=59, second=50)
        row = self.store.rows[campaign]
        row['next_action_at'] = campaigns.utc_naive(self.now)
        await self.supervisor.tick(self.now)
        self.engine.status.update(active=False, run_state='blocked', reason_code='step_budget_exhausted',
                                  steps_taken=12, successful_steps=12)
        self.now += timedelta(seconds=20)
        row = await self.store.get(campaign)
        usage = campaigns.validate_usage(row['usage'])
        await self.supervisor._run_ended(row, self.now, usage, self.engine.get_status(SESSION))
        row = await self.store.get(campaign)
        self.assertEqual(row['state'], 'scheduled')
        self.assertEqual(row['next_action_at'], campaigns.utc_naive(MONDAY + timedelta(days=1)))

    async def test_mapping_needs_no_model_but_every_other_preflight_still_applies(self):
        self.preflight.side_effect = AssertionError('a model preflight was made')
        campaign = await self.create(2)
        await self.supervisor.tick(self.now)
        self.assertEqual((await self.store.get(campaign))['state'], 'running')
        for change in ('tools', 'scope', 'blocked'):
            with self.subTest(change=change):
                self.setUp()
                campaign = await self.create(2)
                if change == 'tools':
                    self.capabilities.return_value = {'tools': ['nmap']}
                else:
                    context = context_for(await self.store.get(campaign), **(
                        {'scope_digest': 'b' * 64} if change == 'scope' else {'worker_blocked': True}))
                    self.supervisor.context_loader = AsyncMock(return_value=context)
                await self.supervisor.tick(self.now)
                self.assertEqual((await self.store.get(campaign))['state'], 'failed')
                self.assertEqual(self.starts(), [])
        self.setUp()
        self.preflight.return_value = {'ready': False, 'code': 'model_not_configured'}
        campaign = await self.create(2, 'http_check')
        await self.supervisor.tick(self.now)
        self.assertEqual(self.starts(), [])

    def test_stored_budgets_and_usage_stay_readable_and_bounded(self):
        self.assertEqual(campaigns.validate_budget({'max_tokens': 5, 'max_cost_microusd': 0})['max_runs'], 1)
        self.assertEqual(campaigns.validate_usage({})['runs_completed'], 0)
        for bad in (0, 51, -1, '2', True, 1.5):
            with self.subTest(bad=bad), self.assertRaises((CampaignValidationError, ValidationError)):
                campaigns.validate_budget({'max_tokens': 5, 'max_cost_microusd': 0, 'max_runs': bad})
        self.assertIn('campaign_run_chained', EVENT_TYPES)
        self.assertEqual(campaigns.required_tools_for_goal('web_mapping'), ('curl',))


class RequestTests(OfflineCase):
    async def asyncTearDown(self):
        app.dependency_overrides.clear()
        await super().asyncTearDown()

    def test_request_contract_bounds_chained_runs(self):
        self.assertEqual(CampaignStartRequest().max_runs, 1)
        self.assertEqual(CampaignStartRequest(goal='web_mapping', max_runs=20).max_runs, 20)
        for body in ({'max_runs': 0}, {'max_runs': 51}, {'goal': 'initial_access'}):
            with self.assertRaises(ValidationError):
                CampaignStartRequest(**body)

    async def test_the_owner_budget_reaches_the_durable_campaign(self):
        app.dependency_overrides[get_current_user] = lambda: TokenData(user_id='owner', username='owner', role='pentester', skill_level='expert')
        created = AsyncMock(return_value={'campaign_id': 'c'})
        with patch('api.routers.pentest.get_accessible_session', AsyncMock(return_value={'user_id': 'owner', 'target': '192.0.2.10'})), \
                patch('api.routers.pentest.campaign_store.latest_active_for_session', AsyncMock(return_value=None)), \
                patch('api.routers.pentest.authoritative_context', AsyncMock(return_value={'scope_digest': 'a' * 64})), \
                patch('api.routers.pentest.get_skill_level_from_db', AsyncMock(return_value='expert')), \
                patch('api.routers.pentest.campaign_supervisor.create', created):
            answer = await self.client.post('/api/pentest/engagement/campaign/start', json={'goal': 'web_mapping', 'max_runs': 4})
        self.assertEqual(answer.status_code, 200, answer.text)
        spec = created.await_args.args[0]
        self.assertEqual((spec.goal, spec.budget.max_runs, spec.required_tools), ('web_mapping', 4, ['curl']))


if __name__ == '__main__':
    unittest.main()
