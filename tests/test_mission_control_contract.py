"""Mission Control versus the backend: enumerations, routes, controls and response shapes (offline).

Every value the interface renders must be one the server produces, and every control it offers must
map to a route the server serves.
"""
import re
import typing
from pathlib import Path

from tests.support import OfflineCase

SRC = Path(__file__).resolve().parents[1] / 'web' / 'mission-control' / 'src'


def ts_list(name: str) -> list[str]:
    source = (SRC / 'contracts.ts').read_text()
    match = re.search(rf"export const {name} = \[([^\]]*)\] as const", source)
    assert match, name
    return re.findall(r"'([^']+)'", match.group(1))


def literal_args(annotation) -> list[str]:
    for arg in typing.get_args(annotation):
        if typing.get_origin(arg) is typing.Literal:
            return list(typing.get_args(arg))
    return list(typing.get_args(annotation))


def api_routes() -> set[tuple[str, str]]:
    from api.main import app
    return {(getattr(route, 'path', ''), method) for route in app.routes for method in getattr(route, 'methods', set()) or set()}


def production_sources() -> dict[Path, str]:
    """Follow the production entries and their local imports, including lazy panels."""
    entries = [SRC.parent / 'index.html']
    core = SRC.parent / 'core.html'
    if core.is_file() and (SRC / 'core.ts').is_file():
        entries.append(core)
    pending = [entry.parent / script.lstrip('/') for entry in entries
               for script in re.findall(r'<script[^>]+src="([^"]+\.ts)"', entry.read_text())]
    sources = {}
    while pending:
        source = pending.pop().resolve()
        if source in sources:
            continue
        content = sources[source] = source.read_text()
        for target in re.findall(r"(?:\bfrom\s+|\bimport\s*(?:\(\s*)?)['\"](\./[^'\"]+)['\"]", content):
            dependency = (source.parent / target).with_suffix('.ts')
            if dependency.is_file():
                pending.append(dependency)
    return sources


class EnumerationContract(OfflineCase):
    def test_contract_lists_equal_backend_definitions(self):
        from api.routers.mission import ErrorOrigin
        from api.routers.pentest import CampaignStartRequest
        from llm.planner_errors import ORIGINS
        from memory.campaign_store import CONTROLS
        from memory.policy_service import DECISIONS, SOURCES
        from memory.team_tasks import OPEN_STATES, Role, State
        from security_tools.intelligence import EXECUTION, INSTALLATION, LIFECYCLE
        expected = {
            'policyDecisions': list(DECISIONS), 'reasonSources': list(SOURCES), 'adapterLifecycle': list(LIFECYCLE),
            'adapterInstallation': list(INSTALLATION), 'adapterExecution': list(EXECUTION), 'campaignControls': list(CONTROLS),
            'campaignGoals': literal_args(CampaignStartRequest.model_fields['goal'].annotation),
            'riskThresholds': literal_args(CampaignStartRequest.model_fields['auto_risk_threshold'].annotation),
            'errorOrigins': list(ORIGINS), 'taskStates': list(typing.get_args(State)), 'agentRoles': list(typing.get_args(Role)),
        }
        for name, values in expected.items():
            with self.subTest(name=name):
                self.assertEqual(ts_list(name), values)
        self.assertEqual(sorted(ts_list('openTaskStates')), sorted(OPEN_STATES))
        self.assertEqual(list(typing.get_args(ErrorOrigin)), list(ORIGINS))

    def test_labels_cover_every_enumerated_value(self):
        source = (SRC / 'contracts.ts').read_text()
        for table, names in (('decisionLabels', ts_list('policyDecisions')), ('originLabels', ts_list('errorOrigins'))):
            block = re.search(rf"export const {table}[^=]*= \{{([^}}]*)\}}", source).group(1)
            self.assertEqual(sorted(re.findall(r"(\w+):", block)), sorted(names), table)

    def test_every_public_admission_reason_has_an_interface_label(self):
        from api.routers.mission import Admission
        reasons = literal_args(Admission.model_fields['reasons'].annotation)
        prerequisites = literal_args(Admission.model_fields['configured_provider_prerequisites'].annotation)
        panel = (SRC / 'panels.ts').read_text()
        block = re.search(r"export const admissionReasons[^=]*= \{(.*?)\n\}", panel, re.S).group(1)
        labelled = set(re.findall(r"^\s*(\w+):", block, re.M))
        self.assertIn('profile_model_sharing_denied', reasons)
        self.assertEqual((set(reasons) | set(prerequisites)) - labelled, set())


class RouteContract(OfflineCase):
    def test_every_api_literal_in_mission_control_maps_to_a_route(self):
        routes = [path for path, _ in api_routes() if path.startswith('/api/')]
        tokenized = [path.strip('/').split('/') for path in routes]
        literals = set()
        sources = production_sources()
        self.assertTrue({'main.ts', 'mission-workspace.ts'} <= {source.name for source in sources})
        for content in sources.values():
            literals.update(re.findall(r"['`](/api/[^'`$?\s]*)", content))
        self.assertGreater(len(literals), 20)
        unmatched = []
        for literal in sorted(literals):
            parts = literal.strip('/').split('/')
            partial = not literal.endswith('/')

            def matches(route: list[str]) -> bool:
                if len(parts) > len(route):
                    return False
                for index, part in enumerate(parts):
                    candidate = route[index]
                    last = index == len(parts) - 1
                    if candidate.startswith('{') or part == candidate or (last and partial and candidate.startswith(part)):
                        continue
                    return False
                return True
            if not any(matches(route) for route in tokenized):
                unmatched.append(literal)
        self.assertEqual(unmatched, [])
        cognition = '/api/mission/{sid}/cognition'
        contracts = {(cognition + suffix, method) for suffix, method in (
            ('', 'GET'), ('', 'POST'), ('/events', 'GET'), ('/graph/{kind}', 'GET'),
            ('/models', 'GET'), ('/analysis', 'POST'), ('/documents', 'POST'), ('/documents/{document_id}', 'GET'),
            ('/documents/{document_id}/passages', 'POST'), ('/documents/{document_id}/passages/{line}/{column}', 'GET'),
            ('/analysis/passages/{role}/{request_id}', 'GET'),
            ('/analysis/description/{role}/{request_id}', 'GET'),
        )}
        self.assertEqual(contracts - api_routes(), set())

    def test_every_offered_campaign_control_is_a_post_route(self):
        routes = api_routes()
        for control in ts_list('campaignControls'):
            with self.subTest(control=control):
                self.assertIn((f'/api/pentest/{{session_id}}/campaign/{control}', 'POST'), routes)
        store = (SRC / 'store.ts').read_text()
        self.assertIn("'campaign/' + action", store)        # the store maps each control to that route
        for path, method in (('/api/engagements/{session_id}/policy', 'GET'), ('/api/sessions/{session_id}/tool-readiness', 'GET'),
                             ('/api/team/{session_id}/model-budget', 'GET'), ('/api/team/{session_id}/model-tariff/refresh', 'POST'),
                             ('/api/mission/{sid}/accounting', 'GET'), ('/api/pentest/{session_id}/campaign/health', 'GET')):
            self.assertIn((path, method), routes)

    def test_control_view_offers_only_backend_declared_controls(self):
        control = (SRC / 'control.ts').read_text()
        views = (SRC / 'views.ts').read_text()
        self.assertIn('controls?.[name])?.allowed === true', control)
        self.assertIn('object(declared?.[name])?.allowed === true', views)
        # No campaign state list decides which controls exist in the interface.
        self.assertNotIn("['scheduled', 'starting', 'running'].includes(campaignState)", views)


class ShapeContract(OfflineCase):
    def test_policy_and_readiness_payloads_satisfy_the_interface_validators(self):
        from memory.campaign_store import CONTROLS, campaign_controls
        from memory.policy_service import evaluate
        from security_tools.adapters import contract_digest
        from security_tools.intelligence import readiness
        api = (SRC / 'api.ts').read_text()
        self.assertIn("value.schema === 'aria.policy.effective.v1'", api)
        view = evaluate({'targets': ['192.168.77.20']}, {}, 'active')
        for key in ('operations', 'profile', 'model', 'summary', 'engagement_blockers', 'worker_status'):
            self.assertIn(key, view)
        report = readiness(None, local_digest=contract_digest(), worker_status='unreachable')
        for key in ('capabilities', 'worker_status', 'lifecycle_summary'):
            self.assertIn(key, report)
        self.assertEqual(sorted(campaign_controls('running')), sorted(CONTROLS))


class AccountingProjection(OfflineCase):
    async def test_absent_usage_ledger_is_zero_but_partial_ledgers_stay_unknown(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, patch
        from api.auth import get_current_user
        from api.main import app
        from llm.engagement_budget import ModelLimits, USAGE_FIELDS, admission_snapshot, model_accounting
        selection = {'provider': 'openrouter', 'model': 'deepseek/deepseek-v4-flash'}
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(user_id='owner', username='owner', role='user')
        self.addCleanup(app.dependency_overrides.pop, get_current_user, None)
        for usage, expected in (({}, 0), ({'calls': 2}, None)):
            budget = {'limits': ModelLimits().model_dump(), 'configured_selection': selection,
                      'admission': admission_snapshot({}, ModelLimits(), selection), 'usage': usage,
                      'attempts': [], 'attempts_limit': 100}
            with self.subTest(usage=usage), patch.object(model_accounting, 'status', AsyncMock(return_value=budget)):
                response = await self.client.get('/api/mission/engagement/accounting')
                self.assertEqual(response.status_code, 200)
                public = response.json()['usage']
                self.assertEqual(public['reported_tokens'], expected)
                if usage == {}:
                    self.assertEqual(set(public.values()), {0})
                    self.assertEqual(set(public), set(USAGE_FIELDS))
