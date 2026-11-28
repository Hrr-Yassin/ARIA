// Live agent topology: the coordinator at the centre, one node per specialist role, and the
// recorded relations between them. Every node and edge is derived from the durable team ledger
// (tasks, their dependencies and evidence inputs) and the registered roster; nothing is simulated.
// Motion encodes state: a pulsing halo marks a role with a running task, a flowing edge marks a
// handoff whose consuming task is running. Motion follows the operator preference and the OS setting.
import { select } from 'd3'
import { type Json, rows, strings, text } from './api'
import { agentRoles, roleLabels } from './contracts'

export type RoleSummary = {
  role: string; label: string; registered: boolean; state: string
  counts: Record<string, number>; tasks: Json[]
}
export type Link = { source: string; target: string; kind: 'assignment' | 'dependency' | 'evidence'; count: number; active: boolean }
export type Topology = { roles: RoleSummary[]; links: Link[] }

const precedence = ['running', 'awaiting_review', 'queued', 'blocked', 'failed', 'completed', 'analyzed', 'cancelled']

/** Pure derivation from ledger records, kept separate so it can be checked without a DOM. */
export function deriveTopology(tasks: Json[], roster: Json[]): Topology {
  const registered = new Set(rows(roster).filter(agent => text(agent.registration) !== 'unavailable').map(agent => text(agent.role)))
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

export function mountTopology(root: HTMLElement, topology: Topology, options: { motion: boolean; inspect: (role: string) => void }) {
  const width = 720, height = 430, cx = width / 2, cy = height / 2 + 6, radius = 168
  const visible = topology.roles.filter(role => role.registered || role.tasks.length)
  const position = new Map<string, { x: number; y: number }>([['coordinator', { x: cx, y: cy }]])
  visible.forEach((role, index) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * index) / Math.max(1, visible.length)
    position.set(role.role, { x: cx + radius * Math.cos(angle), y: cy + radius * 0.82 * Math.sin(angle) })
  })
  if (!visible.length) {
    // An empty canvas with a lone hub reads as broken; say what the ledger actually holds.
    const note = document.createElement('p')
    note.className = 'empty topology-empty'
    note.textContent = 'No specialist role is registered and no task is recorded for this session yet. ' +
      'The graph appears when the coordinator assigns work.'
    root.classList.add('is-empty')
    root.replaceChildren(note)
    return () => root.replaceChildren()
  }
  root.classList.remove('is-empty')
  root.replaceChildren()
  root.classList.toggle('topology-motion', options.motion)
  const svg = select(root).append('svg').attr('viewBox', `0 0 ${width} ${height}`).attr('role', 'group')
    .attr('aria-label', 'Agent topology: coordinator, specialist roles and recorded handoffs')
  const markerId = 'topology-arrow-' + crypto.randomUUID()
  svg.append('defs').append('marker').attr('id', markerId).attr('viewBox', '0 0 10 10').attr('refX', 9).attr('refY', 5)
    .attr('markerWidth', 7).attr('markerHeight', 7).attr('orient', 'auto')
    .append('path').attr('d', 'M0,0 L10,5 L0,10 Z').attr('class', 'topology-arrowhead')
  const drawn = topology.links.filter(link => position.has(link.source) && position.has(link.target))
  const edge = svg.append('g').attr('class', 'topology-links').selectAll('path').data(drawn).join('path')
    .attr('class', link => `topology-link is-${link.kind}` + (link.active ? ' is-active' : ''))
    .attr('stroke-width', link => Math.min(5, 1.2 + Math.log2(1 + link.count)))
    .attr('marker-end', link => link.kind === 'evidence' ? null : `url(#${markerId})`)
    .attr('d', link => {
      const a = position.get(link.source)!, b = position.get(link.target)!
      const dx = b.x - a.x, dy = b.y - a.y, length = Math.hypot(dx, dy) || 1
      const pad = 34, sx = a.x + (dx / length) * pad, sy = a.y + (dy / length) * pad
      const ex = b.x - (dx / length) * (pad + 4), ey = b.y - (dy / length) * (pad + 4)
      if (link.kind === 'assignment') return `M${sx},${sy} L${ex},${ey}`
      // Bend handoffs away from the hub so they never cross the coordinator or its label.
      const bend = link.kind === 'evidence' ? 0.22 : 0.32
      const midX = (sx + ex) / 2, midY = (sy + ey) / 2
      let nx = -dy / length, ny = dx / length
      if ((midX + nx - cx) ** 2 + (midY + ny - cy) ** 2 < (midX - nx - cx) ** 2 + (midY - ny - cy) ** 2) { nx = -nx; ny = -ny }
      const distance = length * bend + Math.max(0, 60 - Math.hypot(midX - cx, midY - cy))
      return `M${sx},${sy} Q${midX + nx * distance},${midY + ny * distance} ${ex},${ey}`
    })
  edge.append('title').text(link => `${link.kind === 'assignment' ? 'Assignment' : link.kind === 'dependency' ? 'Dependency handoff' :
    'Shared evidence'} · ${link.count} recorded${link.active ? ' · consuming task running' : ''}`)

  const nodes = [{ role: 'coordinator', label: 'Coordinator', state: topology.roles.some(role => role.counts.running) ? 'running' : 'recorded',
    counts: {} as Record<string, number>, tasks: [] as Json[], registered: true }, ...visible]
  const group = svg.append('g').attr('class', 'topology-nodes').selectAll('g').data(nodes).join('g')
    .attr('class', node => 'topology-node' + (node.role === 'coordinator' ? ' is-hub' : ''))
    .attr('data-state', node => node.state)
    .attr('transform', node => `translate(${position.get(node.role)!.x},${position.get(node.role)!.y})`)
    .attr('tabindex', node => node.role === 'coordinator' ? null : 0)
    .attr('role', node => node.role === 'coordinator' ? null : 'button')
    .attr('aria-label', node => node.role === 'coordinator' ? null :
      `${node.label}: ${node.state.replace(/_/g, ' ')}, ${node.tasks.length} tasks`)
  group.append('circle').attr('class', 'topology-halo').attr('r', node => node.role === 'coordinator' ? 40 : 34)
  group.append('circle').attr('class', 'topology-core').attr('r', node => node.role === 'coordinator' ? 32 : 27)
  // Ring segments: share of the role's tasks in each state.
  const arcs = (node: typeof nodes[number]) => {
    const total = node.tasks.length
    if (!total) return []
    let start = -Math.PI / 2
    return precedence.filter(state => node.counts[state]).map(state => {
      const sweep = (2 * Math.PI * node.counts[state]) / total
      const segment = { state, start, end: start + sweep - (total > 1 ? 0.04 : 0) }
      start += sweep
      return segment
    })
  }
  group.selectAll('path.topology-segment').data(node => arcs(node)).join('path')
    .attr('class', 'topology-segment').attr('data-state', segment => segment.state)
    .attr('d', segment => {
      const r = 31, large = segment.end - segment.start > Math.PI ? 1 : 0
      const x1 = r * Math.cos(segment.start), y1 = r * Math.sin(segment.start)
      const x2 = r * Math.cos(segment.end), y2 = r * Math.sin(segment.end)
      return segment.end - segment.start >= 2 * Math.PI - 0.01 ? `M0,${-r} A${r},${r} 0 1 1 -0.01,${-r}` : `M${x1},${y1} A${r},${r} 0 ${large} 1 ${x2},${y2}`
    })
  group.append('text').attr('class', 'topology-count').attr('dy', '0.35em')
    .text(node => node.role === 'coordinator' ? String(topology.roles.reduce((sum, role) => sum + role.tasks.length, 0)) : String(node.tasks.length))
  group.append('text').attr('class', 'topology-label').attr('dy', node => node.role === 'coordinator' ? 54 : 48).text(node => node.label)
  group.append('text').attr('class', 'topology-state').attr('dy', node => node.role === 'coordinator' ? 68 : 62)
    .text(node => node.role === 'coordinator' ? 'tasks in ledger' : node.state === 'idle' ? 'idle' :
      [['running', 'running'], ['queued', 'queued'], ['awaiting_review', 'review'], ['completed', 'done'], ['analyzed', 'analyzed'], ['failed', 'failed']]
        .filter(([state]) => node.counts[state]).map(([state, label]) => `${node.counts[state]} ${label}`).join(' · ') || node.state.replace(/_/g, ' '))
  group.filter(node => node.role !== 'coordinator')
    .on('click', (_, node) => options.inspect(node.role))
    .on('keydown', (event: KeyboardEvent, node) => {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); options.inspect(node.role) }
    })
  return () => { svg.remove() }
}
