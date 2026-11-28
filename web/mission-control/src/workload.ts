// Task progress as proportions: one stacked bar per agent role and one for the whole ledger.
// Counts come straight from recorded task states; an empty bar means no task is recorded,
// never "idle by assumption".
import { text, type Json } from './values'
import { count, date, el, human } from './dom'
import type { RoleSummary } from './roles'

export const stateOrder = ['running', 'awaiting_review', 'queued', 'blocked', 'completed', 'analyzed', 'failed', 'cancelled']
const settled = new Set(['completed', 'analyzed', 'failed', 'cancelled'])

export function stateCounts(tasks: Json[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const task of tasks) counts[text(task.state, 'unknown')] = (counts[text(task.state, 'unknown')] ?? 0) + 1
  return counts
}

const ordered = (counts: Record<string, number>) =>
  [...stateOrder, ...Object.keys(counts).filter(state => !stateOrder.includes(state)).sort()].filter(state => counts[state])

export function stateBar(counts: Record<string, number>, label: string): HTMLElement {
  const total = Object.values(counts).reduce((sum, value) => sum + value, 0)
  const bar = el('div', 'state-bar' + (total ? '' : ' is-empty'))
  bar.setAttribute('role', 'img')
  bar.setAttribute('aria-label', label + ': ' + (total ? ordered(counts).map(state => counts[state] + ' ' + human(state).toLowerCase()).join(', ') : 'no tasks recorded'))
  for (const state of ordered(counts)) {
    const segment = el('span', 'state-seg')
    segment.dataset.state = state
    segment.style.flexGrow = String(counts[state])
    segment.title = human(state) + ' · ' + counts[state]
    bar.append(segment)
  }
  return bar
}

export function stateLegend(counts: Record<string, number>): HTMLElement {
  return el('div', 'state-legend', ...ordered(counts).map(state => {
    const item = el('span', 'state-key', el('i', ''), human(state), el('strong', '', count(counts[state])))
    item.dataset.state = state
    return item
  }))
}

/** Ledger-wide progress: settled share plus the state mix. */
export function progressSummary(tasks: Json[]): HTMLElement {
  const counts = stateCounts(tasks)
  const total = tasks.length
  const done = Object.entries(counts).filter(([state]) => settled.has(state)).reduce((sum, [, value]) => sum + value, 0)
  const open = total - done
  return el('div', 'progress-summary',
    el('div', 'progress-head', el('strong', '', count(total) + (total === 1 ? ' task' : ' tasks')),
      el('span', 'subtle', count(done) + ' settled · ' + count(open) + ' open')),
    stateBar(counts, 'Ledger progress'), stateLegend(counts))
}

/** One row per role: who holds work, in which state, and when work was last assigned. */
export function workload(roles: RoleSummary[], inspect: (role: string) => void, inspectable: (role: string) => boolean): HTMLElement {
  const busiest = Math.max(1, ...roles.map(role => role.tasks.length))
  const rowsNode = roles.map(role => {
    const total = role.tasks.length
    const done = role.tasks.filter(task => settled.has(text(task.state))).length
    const latest = role.tasks.map(task => Date.parse(text(task.created_at))).filter(Number.isFinite).sort((a, b) => b - a)[0]
    const bar = stateBar(stateCounts(role.tasks), role.label)
    // Bar length is relative to the busiest role so load is comparable at a glance.
    bar.style.width = total ? Math.max(6, (100 * total) / busiest) + '%' : '100%'
    const body = [el('span', 'workload-name', el('strong', '', role.label),
      el('small', '', role.registered ? (total ? human(role.state) : 'Registered · no task recorded') : 'Not registered')),
      el('span', 'workload-track', bar),
      el('span', 'workload-count', el('strong', '', count(total)), el('small', '', total ? count(done) + ' settled' : '—')),
      el('span', 'workload-latest', latest ? date(latest) : 'No assignment recorded')]
    if (!inspectable(role.role)) return el('div', 'workload-row', ...body)
    const row = el('button', 'workload-row', ...body)
    row.type = 'button'
    row.setAttribute('aria-label', role.label + ': ' + total + ' recorded tasks, ' + done + ' settled. Open agent details')
    row.addEventListener('click', () => inspect(role.role))
    return row
  })
  return el('div', 'workload', el('div', 'workload-head', el('span', '', 'Agent'), el('span', '', 'Recorded task states'),
    el('span', '', 'Tasks'), el('span', '', 'Latest assignment')), ...rowsNode)
}
