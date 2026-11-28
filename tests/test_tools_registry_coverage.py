"""Offensive tool planning coverage stays descriptive and routed.

Newly integrated tools are planning metadata: the planner may route them to
specialist agents and the knowledge catalog may describe them, but no entry
grants worker capability, scope or execution authority.
"""
from config.tool_knowledge import catalog, for_tools
from config.tools_registry import TOOL_AGENT_MAP
from tests.support import OfflineCase

# whatweb and wafw00f have graduated from planning-only to executable typed
# adapters (security_tools.adapters); they are covered by the adapter contract
# tests and are intentionally no longer asserted as planning-only here.
NEW_OFFENSIVE_TOOLS = {
    'assetfinder', 'dnsx', 'fierce', 'shodan', 'cewl',
    'unicornscan', 'naabu', 'zmap', 'arp-scan', 'ike-scan',
    'onesixtyone', 'snmpwalk', 'snmp-check', 'nbtscan', 'ldapsearch',
    'rpcclient', 'netexec',
    'feroxbuster', 'dirsearch', 'arjun',
    'wapiti', 'commix', 'dalfox',
    'crunch', 'medusa', 'ncrack',
    'beef', 'impacket',
    'responder', 'bettercap', 'mitmproxy',
    'aircrack-ng',
}
AGENT_ROLES = {'recon', 'scan', 'vuln', 'exploit'}


class OffensiveToolCoverageTests(OfflineCase):
    def test_more_than_thirty_offensive_tools_are_integrated(self):
        integrated = NEW_OFFENSIVE_TOOLS & set(TOOL_AGENT_MAP)
        self.assertEqual(integrated, NEW_OFFENSIVE_TOOLS)
        self.assertGreaterEqual(len(integrated), 31)
        self.assertGreaterEqual(len(TOOL_AGENT_MAP), 58)

    def test_every_integrated_tool_has_reviewed_descriptive_knowledge(self):
        rows = {row['tool']: row for row in catalog()}
        missing = NEW_OFFENSIVE_TOOLS - set(rows)
        self.assertEqual(missing, set())
        for tool in NEW_OFFENSIVE_TOOLS:
            row = rows[tool]
            for field in ('purpose', 'license', 'official_documentation',
                          'known_limitations', 'security_implications'):
                self.assertTrue(row[field], tool)
            self.assertEqual(row['integration_status'],
                             'planning catalog or relevant offline candidate only', tool)
            self.assertFalse(row['historical_operationally_verified'], tool)

    def test_every_integrated_tool_routes_to_a_specialist_agent(self):
        for tool in NEW_OFFENSIVE_TOOLS:
            self.assertIn(TOOL_AGENT_MAP[tool], AGENT_ROLES, tool)

    def test_planning_entries_grant_no_execution_authority(self):
        facts = for_tools({'zmap', 'beef', 'netexec'})
        self.assertEqual([fact['tool'] for fact in facts], ['beef', 'netexec', 'zmap'])
        for fact in facts:
            self.assertIsNone(fact['runtime_version'])
            self.assertIn('descriptive knowledge only', fact['authority'])
