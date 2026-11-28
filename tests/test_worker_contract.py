"""A worker on another typed-tool contract refuses every typed command; ARIA must say so first.

The worker decodes ``aria-tool`` commands only under its own ``contract_digest``. When the API
signs with a different one, every typed command was planned, approved and then refused as a
generic "check flags and ports" rejection. These checks keep AUTO and dispatch consistent with
tool readiness: plan with tools the worker accepts, or stop before any model call or approval.
"""
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from agents.autonomous_engine import TYPED_CONTRACT_NOTICE, AutonomousEngine, typed_contract_gate
from memory.worker_jobs import WorkerJobs
from orchestrator.blockers import http_blocker
from security_tools.adapters import contract_digest, encode
from security_tools.intelligence import readiness, typed_contract
from tests.support import OfflineCase
from tests.test_p1_workers import MemoryJobs, MockWorker

OTHER = '0' * 64
LIMITS = {'version': 1, 'networks': ['192.0.2.0/24'], 'tcp_ports': [80]}
SCOPE = {'targets': ['192.0.2.1'], 'ports': [80]}
TYPED_TOOLS = ('nmap.tcp.connect.v1', 'httpx.http.probe.v1')


def advertised(digest):
    return {'tools': ['curl', 'httpx', 'nmap'], 'execution_constraints': LIMITS,
            'typed_adapters': {capability: 1 for capability in TYPED_TOOLS}, 'typed_registry_sha256': digest}


def lab_scope(*permitted):
    return {**SCOPE, 'engagement_profile': {
        'kind': 'private_lab', 'integrity': 'valid', 'intensity': 'standard',
        'permitted_capabilities': list(permitted), 'prohibited_capabilities': []}}


class TypedContractState(OfflineCase):
    def test_contract_state_is_the_one_readiness_reports(self):
        self.assertEqual(typed_contract(advertised(contract_digest()), contract_digest()), 'matched')
        self.assertEqual(typed_contract(advertised(OTHER), contract_digest()), 'mismatch')
        self.assertEqual(typed_contract(advertised(None), contract_digest()), 'not_reported')
        self.assertEqual(typed_contract(None, contract_digest()), 'not_reported')
        report = readiness(advertised(OTHER), local_digest=contract_digest())
        self.assertEqual(report['contract'], 'mismatch')
        self.assertFalse(any(entry['selectable'] for entry in report['capabilities']))

    def test_mismatch_plans_with_plain_tools_and_says_why(self):
        scope = lab_scope('curl', 'nmap', *TYPED_TOOLS)
        planned, notice = typed_contract_gate(advertised(OTHER), scope, 'discovery')
        self.assertEqual(planned['typed_adapters'], {})
        self.assertEqual(planned['tools'], ['curl', 'httpx', 'nmap'])
        self.assertEqual(notice, TYPED_CONTRACT_NOTICE)
        self.assertIn('worker_contract_mismatch', notice)
        for unchanged in (advertised(contract_digest()), advertised(None)):
            with self.subTest(digest=unchanged['typed_registry_sha256']):
                self.assertEqual(typed_contract_gate(unchanged, scope, 'discovery'), (unchanged, ''))

    def test_mismatch_stops_when_the_profile_forbids_the_plain_replacement(self):
        with self.assertRaises(PermissionError) as denied:
            typed_contract_gate(advertised(OTHER), lab_scope('curl', *TYPED_TOOLS), 'discovery')
        self.assertEqual(str(denied.exception), 'nmap')
        planned, _ = typed_contract_gate(advertised(OTHER), lab_scope('curl', *TYPED_TOOLS), 'http_check')
        self.assertEqual(planned['typed_adapters'], {})       # an HTTP check needs only curl


class TypedContractDispatch(OfflineCase):
    async def dispatch(self, digest):
        store, client = MemoryJobs(), MockWorker()
        client.capabilities = AsyncMock(return_value=advertised(digest))
        client.release.set()
        jobs = WorkerJobs(store, client, AsyncMock(return_value={'scope': SCOPE}))
        command = encode({'tool': 'nmap', 'parameters': {'host': '192.0.2.1', 'ports': [80]}})
        with patch('memory.worker_jobs.settings.KALI_AGENT_URL', 'http://fixture.invalid'), \
                patch('memory.worker_jobs.settings.KALI_WORKER_PROTOCOL', 'jobs-v1'):
            try:
                result = await jobs.execute('job', 'owner', 'engagement', command, 10,
                                            authorization_check=AsyncMock(return_value={'scope': SCOPE}))
            except HTTPException as exc:
                return exc, client, store
        return result, client, store

    async def test_mismatch_is_named_and_nothing_is_dispatched(self):
        refused, client, store = await self.dispatch(OTHER)
        self.assertIsInstance(refused, HTTPException)
        self.assertEqual(refused.status_code, 409)
        blocker = http_blocker(refused)
        self.assertEqual(blocker['reason_code'], 'worker_contract_mismatch')
        self.assertIn('contract', blocker['explanation'])
        self.assertEqual(client.submits, 0)
        self.assertEqual((await store.get('job'))['state'], 'cancelled')

    async def test_matching_contract_still_dispatches(self):
        # The mock's receipt carries no adapter attestation, so receipt validation (not this gate)
        # decides the outcome afterwards; what matters here is that the command was sent.
        result, client, _ = await self.dispatch(contract_digest())
        self.assertEqual(client.submits, 1)
        if isinstance(result, HTTPException):
            self.assertNotEqual(http_blocker(result)['reason_code'], 'worker_contract_mismatch')


class TypedContractAutoStart(OfflineCase):
    async def start(self, scope):
        engine = AutonomousEngine()
        preflight = AsyncMock(return_value={'ready': True})
        with patch('agents.autonomous_engine.execution_authorization._context', AsyncMock(return_value={'scope': scope})), \
                patch('agents.autonomous_engine.execution_authorization._validate'), \
                patch('agents.autonomous_engine.worker_jobs.client.capabilities', AsyncMock(return_value=advertised(OTHER))), \
                patch('llm.pool_manager.pool_manager.planner_preflight', preflight), \
                patch('agents.autonomous_engine.knowledge_store.restore', AsyncMock()), \
                patch.object(engine, '_run_loop', AsyncMock()) as run:
            result = await engine.start('engagement', 'owner', goal='discovery', target='192.0.2.1')
            task = engine._tasks.get('engagement')
            if task:
                await task
        return engine, result, preflight, run

    async def test_auto_plans_with_plain_tools_and_records_why(self):
        engine, result, preflight, run = await self.start(lab_scope('curl', 'nmap', *TYPED_TOOLS))
        self.assertEqual(result['status'], 'started')
        state = engine._runs['engagement']
        self.assertEqual(state.capabilities['typed_adapters'], {})
        notice = [event for event in state.activity_log if event.get('reason_code') == 'worker_contract_mismatch']
        self.assertEqual([event['action'] for event in notice], [TYPED_CONTRACT_NOTICE])
        preflight.assert_awaited_once()
        run.assert_awaited_once()

    async def test_auto_stops_before_any_model_call_without_a_permitted_replacement(self):
        engine, result, preflight, run = await self.start(lab_scope('curl', *TYPED_TOOLS))
        self.assertFalse(result['active'])
        self.assertEqual(result['reason_code'], 'worker_contract_mismatch')
        self.assertIn('plain nmap', result['reason'])
        self.assertEqual(result['planning_attempts'], 0)
        preflight.assert_not_awaited()
        run.assert_not_awaited()
        self.assertEqual(engine._tasks, {})
