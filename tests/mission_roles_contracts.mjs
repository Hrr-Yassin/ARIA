// Agent role derivation (web/mission-control/src/roles.ts) and task-state counts
// (web/mission-control/src/workload.ts) against fixtures shaped like the real API responses.
// Run: node --experimental-strip-types tests/mission_roles_contracts.mjs
import assert from 'node:assert/strict'
import { register } from 'node:module'

// Mission Control sources import siblings without extensions (Vite resolves them); map them to .ts here.
register('data:text/javascript,' + encodeURIComponent(`
export async function resolve(specifier, context, next) {
  if (/^\\.\\.?\\//.test(specifier) && !/\\.[cm]?[jt]s$/.test(specifier)) {
    try { return await next(specifier + '.ts', context) } catch {}
  }
  return next(specifier, context)
}`))
const { deriveTopology } = await import('../web/mission-control/src/roles.ts')
const { stateCounts } = await import('../web/mission-control/src/workload.ts')

// GET /api/mission/agents keys each role by `id`; `role` is the human description (api/routers/mission.py).
const roster = [
  { id: 'recon', role: 'Reconnaissance — Target Profiling', registration: 'team_specialist' },
  { id: 'scan', role: 'Scan & Enumeration — Service Discovery', registration: 'team_specialist' },
  { id: 'vuln', role: 'Vulnerability Analysis — CVE Mapping & Validation', registration: 'team_specialist' },
  { id: 'web_intel', role: 'Web Intel — Passive HTTP Analyst', registration: 'team_specialist' },
  { id: 'correlation', role: 'Correlation & Kill Chain — Cross-Agent Intelligence', registration: 'team_specialist' },
  { id: 'report', role: 'Reporting & Risk — Professional Reports', registration: 'unavailable' },
  { id: 'planner', role: 'Attack Planner — Goal-Driven Path Builder', registration: 'internal' }
]

// Registered specialists appear even before any task exists; an unavailable role does not.
let topology = deriveTopology([], roster)
const byRole = Object.fromEntries(topology.roles.map(role => [role.role, role]))
assert.equal(byRole.recon.registered, true, 'roster ids register their roles')
assert.equal(byRole.recon.state, 'idle')
assert.equal(byRole.correlation.registered, true)
assert.equal(byRole.report.registered, false, 'an unavailable registration is not a registered role')
assert.equal(byRole.planner, undefined, 'internal roles are not drawn as specialists')
assert.deepEqual(topology.links, [])

// Relations come only from stored records: assignments, dependencies and shared evidence inputs.
const tasks = [
  { id: 't1', owner_role: 'web_intel', state: 'completed', dependencies: [], evidence_inputs: ['e1'] },
  { id: 't2', owner_role: 'vuln', state: 'running', dependencies: ['t1'], evidence_inputs: ['e1'] },
  { id: 't3', owner_role: 'correlation', state: 'blocked', dependencies: ['t1', 't2'], evidence_inputs: [] },
  { id: 't4', owner_role: 'vuln', state: 'cancelled', dependencies: [], evidence_inputs: [] }
]
topology = deriveTopology(tasks, roster)
const link = (kind, source, target) => topology.links.find(item => item.kind === kind && item.source === source && item.target === target)
assert.equal(link('assignment', 'coordinator', 'vuln').count, 2)
assert.equal(link('assignment', 'coordinator', 'vuln').active, true, 'a running consuming task marks the assignment active')
assert.equal(link('dependency', 'web_intel', 'vuln').count, 1)
assert.equal(link('dependency', 'web_intel', 'correlation').count, 1)
assert.equal(link('dependency', 'vuln', 'correlation').active, false, 'the consuming correlation task is blocked, not running')
const shared = topology.links.filter(item => item.kind === 'evidence')
assert.equal(shared.length, 1, 'two roles citing e1 share one undirected evidence link')
assert.deepEqual([shared[0].source, shared[0].target].sort(), ['vuln', 'web_intel'])
const vuln = topology.roles.find(role => role.role === 'vuln')
assert.equal(vuln.state, 'running', 'running outranks other states for the role summary')
assert.deepEqual(vuln.counts, { running: 1, cancelled: 1 })

// Task-state counts feed the progress bars; unknown states are kept, not dropped.
assert.deepEqual(stateCounts([...tasks, { id: 't5' }]), { completed: 1, running: 1, blocked: 1, cancelled: 1, unknown: 1 })

console.log('Mission Control role relations and task-state contracts passed')
