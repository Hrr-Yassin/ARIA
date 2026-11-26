"""Backend-declared campaign controls, campaign restart and duplicate open-task prevention (offline)."""
import copy
import uuid
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from memory.campaign_store import CONTROLS, LIVE_STATES, TERMINAL_STATES, campaign_controls
from memory.team_tasks import CreateTask, TaskSpec, TeamStore, Transition, task_signature
from tests.support import OfflineCase

ALL_STATES = sorted(LIVE_STATES | TERMINAL_STATES | {'not_started'})


def spec(**changes):
    values = dict(owner_role='web_intel', objective='Assess saved HTTP observations',
                  expected_output='Evidence-linked observations', completion_criteria=['Cite evidence or uncertainty'])
    values.update(changes)
    return TaskSpec(**values)


class CampaignControls(OfflineCase):
    def test_controls_mirror_the_supervisor_transitions(self):
        allowed = {name: {state for state in ALL_STATES if campaign_controls(state)[name]['allowed']} for name in CONTROLS}
        self.assertEqual(allowed['pause'], {'scheduled', 'starting', 'running'})
        self.assertEqual(allowed['resume'], {'paused'})
        self.assertEqual(allowed['cancel'], set(LIVE_STATES) - {'cancelling'})
        self.assertEqual(allowed['restart'], set(TERMINAL_STATES))
        self.assertEqual(allowed['start'], {'not_started'} | set(TERMINAL_STATES))
        for state in ALL_STATES:
            for name, control in campaign_controls(state).items():
                with self.subTest(state=state, control=name):
                    self.assertEqual(bool(control['reason']), not control['allowed'])   # every refusal is explained
        self.assertEqual(campaign_controls(None), campaign_controls('not_started'))

    async def test_supervisor_accepts_what_the_controls_offer(self):
        """Every offered pause/resume/cancel is accepted by the real supervisor rules."""
        from orchestrator.campaign_supervisor import CampaignSupervisor
        from memory.campaign_store import CampaignConflict
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for state in [value for value in ALL_STATES if value != 'not_started']:
            for name in ('pause', 'resume', 'cancel'):
                row = {'id': 'c1', 'owner_id': 'owner', 'session_id': 's', 'state': state,
                       'usage': {}, 'schedule': {}, 'retry': {'count': 0, 'max': 3, 'last_reason': ''}}
                store = SimpleNamespace(get=AsyncMock(return_value=row),
                                        transition=AsyncMock(return_value={**row, 'state': 'transitioned'}))
                supervisor = CampaignSupervisor.__new__(CampaignSupervisor)
                supervisor.store, supervisor._token, supervisor._clock = store, 'token', None
                supervisor._owned = AsyncMock(return_value=row)
                supervisor._status = lambda value, now: value
                with self.subTest(state=state, control=name):
                    offered = campaign_controls(state)[name]['allowed']
                    if name == 'resume':
                        if offered:
                            continue                       # resume validates schedule data; covered by supervisor tests
                        with self.assertRaises(CampaignConflict):
                            await supervisor.resume('c1', 'owner', now=now)
                        continue
                    try:
                        await getattr(supervisor, name)('c1', 'owner', now=now)
                        accepted = True
                    except CampaignConflict:
                        accepted = False
                    if offered:
                        self.assertTrue(accepted)
                        store.transition.assert_awaited()

    async def test_restart_reuses_the_full_start_path_with_previous_limits(self):
        from api.auth import get_current_user
        from api.main import app
        owner = SimpleNamespace(user_id='owner', username='owner', role='user')
        app.dependency_overrides[get_current_user] = lambda: owner
        self.addCleanup(app.dependency_overrides.pop, get_current_user, None)
        row = {'id': 'old', 'state': 'completed', 'goal': 'web_mapping', 'target': 'http://192.168.77.20/',
               'objective': 'Map the lab application', 'max_steps': 8, 'auto_risk_threshold': 'green_only',
               'schedule': {'timezone': 'UTC', 'weekdays': [0, 1, 2, 3, 4], 'window_start': '08:00',
                            'window_end': '18:00', 'daily_runtime_seconds': 3600},
               'budget': {'max_tokens': 50000, 'max_cost_microusd': 20000, 'max_runs': 3},
               'retry': {'count': 1, 'max': 2, 'last_reason': ''}}
        start = AsyncMock(return_value={'campaign_id': 'new', 'state': 'scheduled'})
        with patch('api.routers.pentest._campaign_for_owner', AsyncMock(return_value=row)), \
             patch('api.routers.pentest.campaign_start', start):
            response = await self.client.post('/api/pentest/engagement/campaign/restart')
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), {'campaign_id': 'new', 'state': 'scheduled', 'restarted_from': 'old'})
            body = start.await_args.args[1]
            self.assertEqual((body.goal, body.max_steps, body.max_runs, body.max_retries, body.window_start),
                             ('web_mapping', 8, 3, 2, '08:00'))
            self.assertEqual((body.max_tokens, body.max_cost_microusd, body.auto_risk_threshold),
                             (50000, 20000, 'green_only'))
            for state in sorted(LIVE_STATES):
                row['state'] = state
                with self.subTest(state=state):
                    denied = await self.client.post('/api/pentest/engagement/campaign/restart')
                    self.assertEqual(denied.status_code, 409)
                    self.assertEqual(denied.json()['detail']['code'], 'campaign_not_ended')
            self.assertEqual(start.await_count, 1)


class DuplicateTasks(OfflineCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.events, self.pending = [], []
        session = SimpleNamespace(id='engagement', user_id='owner', scope={'targets': ['app.example.test']}, metadata_={})

        async def commit():
            self.events.extend(copy.deepcopy(row.metadata_) for row in self.pending)
            self.pending.clear()
        database = SimpleNamespace(add=self.pending.append, commit=AsyncMock(side_effect=commit))
        manager = AsyncMock()
        manager.__aenter__.return_value = database
        self.stack = ExitStack()
        self.stack.enter_context(patch('memory.team_tasks.async_session', return_value=manager))
        self.stack.enter_context(patch('memory.team_tasks.owned_engagement', AsyncMock(return_value=session)))
        self.stack.enter_context(patch.object(TeamStore, '_events', AsyncMock(side_effect=lambda *args: copy.deepcopy(self.events))))
        self.store = TeamStore()

    async def asyncTearDown(self):
        self.stack.close()
        await super().asyncTearDown()

    async def submit(self, request_id=None, **changes):
        return await self.store.create('engagement', 'owner', CreateTask(request_id=request_id or uuid.uuid4(), task=spec(**changes)),
                                       reject_duplicates=True)

    async def test_equivalent_open_task_is_rejected_with_its_identity(self):
        first = await self.submit()
        with self.assertRaises(HTTPException) as denied:
            await self.submit(objective='  assess SAVED http   observations ')     # same work, different spelling
        self.assertEqual(denied.exception.status_code, 409)
        self.assertEqual(denied.exception.detail['code'], 'duplicate_task')
        self.assertEqual(denied.exception.detail['existing_task_id'], first['entity_id'])
        self.assertEqual(len(self.events), 1)

    async def test_retries_different_work_and_finished_tasks_are_not_duplicates(self):
        request = uuid.uuid4()
        first = await self.submit(request)
        retried = await self.submit(request)                    # idempotent retry of the same request
        self.assertTrue(retried['duplicate'])
        await self.submit(owner_role='recon')                   # same objective, different specialist
        await self.submit(objective='Assess saved HTML forms')  # different work
        await self.store.transition('engagement', 'owner', first['entity_id'],
                                    Transition(request_id=uuid.uuid4(), state='cancelled', reason='superseded', expected_revision=1))
        again = await self.submit()                              # the original is no longer open
        self.assertFalse(again['duplicate'])

    async def test_internal_creation_keeps_its_previous_behavior(self):
        await self.submit()
        event = await self.store.create('engagement', 'owner', CreateTask(request_id=uuid.uuid4(), task=spec()))
        self.assertFalse(event['duplicate'])

    def test_signature_ignores_order_and_whitespace_only(self):
        base = {'owner_role': 'vuln', 'objective': 'Check  login', 'dependencies': ['b', 'a'], 'evidence_inputs': ['e2', 'e1']}
        self.assertEqual(task_signature(base), task_signature({**base, 'objective': 'check login',
                                                               'dependencies': ['a', 'b'], 'evidence_inputs': ['e1', 'e2']}))
        self.assertNotEqual(task_signature(base), task_signature({**base, 'evidence_inputs': ['e1']}))
