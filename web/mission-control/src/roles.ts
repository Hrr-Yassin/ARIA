// Role summaries and recorded relations between agent roles, derived only from the durable team
// ledger (tasks, their dependencies and evidence inputs) and the registered roster. No DOM, no d3:
// the workload panel, handoff list and topology drawing all read the same derivation.
import { type Json, rows, strings, text } from './values'
import { agentRoles, roleLabels } from './contracts'

export type RoleSummary = {
  role: string; label: string; registered: boolean; state: string
  counts: Record<string, number>; tasks: Json[]
}
export type Link = { source: string; target: string; kind: 'assignment' | 'dependency' | 'evidence'; count: number; active: boolean }
export type Topology = { roles: RoleSummary[]; links: Link[] }

export const precedence = ['running', 'awaiting_review', 'queued', 'blocked', 'failed', 'completed', 'analyzed', 'cancelled']

/** Pure derivation from ledger records, kept separate so it can be checked without a DOM. */
export function deriveTopology(tasks: Json[], roster: Json[]): Topology {
  // /api/mission/agents keys each role by `id`; `role` carries the human description.
  const registered = new Set(rows(roster).filter(agent => ['team_specialist', 'review_only'].includes(text(agent.registration)))
    .map(agent => text(agent.id)).filter(Boolean))
  const byRole = new Map<string, Json[]>()
  for (const task of tasks) {
    const role = text(task.owner_role)
    if (!role) continue
    byRole.set(role, [...(byRole.get(role) ?? []), task])
  }
  // Circle order follows the work pipeline so the usual handoffs join neighbouring roles.
  const pipeline = ['recon', 'scan', 'vuln', 'correlation', 'report', 'web_intel']
  const known = [...pipeline.filter(role => (agentRoles as readonly string[]).includes(role)),
    ...agentRoles.filter(role => !pipeline.includes(role))]
  const roleNames = [...known, ...[...byRole.keys()].filter(role => !known.includes(role))]
  const roles: RoleSummary[] = roleNames.map(role => {
    const owned = byRole.get(role) ?? []
    const counts: Record<string, number> = {}
    for (const task of owned) counts[text(task.state, 'unknown')] = (counts[text(task.state, 'unknown')] ?? 0) + 1
    const state = precedence.find(name => counts[name]) ?? (owned.length ? 'recorded' : 'idle')
    return { role, label: roleLabels[role] ?? role, registered: registered.has(role) || owned.length > 0, state, counts, tasks: owned }
  })
  const taskRole = new Map(tasks.map(task => [text(task.id), text(task.owner_role)]))
  const links = new Map<string, Link>()
  const add = (source: string, target: string, kind: Link['kind'], active: boolean) => {
    if (!source || !target || source === target) return
    const key = kind === 'evidence' ? [kind, ...[source, target].sort()].join(':') : [kind, source, target].join(':')
    const link = links.get(key) ?? { source, target, kind, count: 0, active: false }
    link.count += 1
    link.active ||= active
    links.set(key, link)
  }
  for (const task of tasks) {
    const role = text(task.owner_role)
    const running = text(task.state) === 'running'
    add('coordinator', role, 'assignment', running)
    for (const dependency of strings(task.dependencies)) add(taskRole.get(dependency) ?? '', role, 'dependency', running)
  }
  const citing = new Map<string, Set<string>>()
  for (const task of tasks) for (const evidence of strings(task.evidence_inputs)) {
    citing.set(evidence, new Set([...(citing.get(evidence) ?? []), text(task.owner_role)]))
  }
  for (const roleSet of citing.values()) {
    const list = [...roleSet].filter(Boolean)
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) add(list[i], list[j], 'evidence', false)
  }
  return { roles, links: [...links.values()] }
}
