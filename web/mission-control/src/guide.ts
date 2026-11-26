import { badge, button, card, date, el, empty, icon, recordButton } from './dom'
import { engagementGuide, type GuideStep, type GuideTarget } from './guide-state'
import type { Detail, Go } from './panels'
import type { MissionStore } from './store'
import { openReport } from './views'

const stepBadges: Record<GuideStep['state'], string> = {
  done: 'Done', ready: 'Action available', waiting: 'Waiting on an earlier step', unknown: 'Source unavailable'
}

/** The guided engagement path: scope, saved capture, evidence, review and report, with the next available action. */
export function engagementPath(store: MissionStore, go: Go, detail: Detail): HTMLElement[] {
  const sid = store.sid
  const guide = engagementGuide({ sid, session: store.slot('session'), traffic: store.slot('traffic'), team: store.slot('team') })
  const open = (target: GuideTarget, trigger?: HTMLButtonElement) => {
    if (target.kind === 'refresh') return void store.refresh(true)
    if (target.kind === 'view') return go(target.view)
    if (target.kind === 'report') return void openReport(store, detail, { id: target.id, title: 'Report draft' })
    // A capture opens its saved inspection, which offers cataloging when it is not yet evidence.
    const signal = store.signal
    if (trigger) trigger.disabled = true
    void import('./traffic').then(module => {
      if (!signal.aborted && store.sid === sid) return module.inspectTrafficCapture(store, detail, { id: target.id })
    }).catch(() => detail('HTTP capture', [empty('The HTTP inspector is unavailable.')])).finally(() => { if (trigger) trigger.disabled = false })
  }
  const actionButton = (label: string, target: GuideTarget, className: string) => {
    const node = button(label, () => open(target, node), className, 'chevron')
    node.dataset.guideTarget = target.kind === 'view' ? target.view : target.kind
    return node
  }

  const next = guide.next
  const callout = next ? el('div', 'callout guide-next' + (next.state === 'unknown' ? ' blocked' : ''),
    icon(next.state === 'unknown' ? 'warning' : 'chevron'), el('div', 'callout-copy',
      el('strong', '', 'Next: ' + (next.action?.label ?? next.label)), el('p', '', next.note)),
    next.action ? actionButton(next.state === 'unknown' ? 'Refresh' : 'Go', next.action.target, 'button primary') : null) :
    el('div', 'callout guide-next', icon('shield'), el('div', 'callout-copy', el('strong', '', 'Every step has a recorded result'),
      el('p', '', 'Report sign-off and submission stay with the researcher.')))
  callout.setAttribute('role', 'status')

  const steps = el('ol', 'program-steps guide-steps', ...guide.steps.map(step => {
    const item = el('li', step.state === 'done' ? 'is-done' : step === next ? 'is-next' : '',
      el('strong', '', step.label), el('small', '', step.note), badge(step.state, stepBadges[step.state]),
      step.action && step !== next ? actionButton(step.action.label, step.action.target, 'text-button') : null)
    item.dataset.step = step.key
    item.dataset.state = step.state
    if (step === next) item.setAttribute('aria-current', 'step')
    return item
  }))

  const awaiting = card('Work awaiting review', guide.awaiting.length ? guide.awaiting.slice(0, 8).map((item): HTMLElement => {
    const node = recordButton(item.title, item.note, item.state, () => open(item.target))
    node.dataset.awaiting = item.kind
    return node
  }).concat(guide.awaiting.length > 8 ? [el('p', 'subtle', (guide.awaiting.length - 8) + ' more in Tasks and Investigation.')] : []) :
    [empty(store.slot('team').state === 'available' ? 'Nothing is waiting on a review or decision.' :
      'The team ledger is not available, so pending reviews cannot be listed.')],
  { action: button('Investigation', () => go('investigation'), 'text-button', 'chevron') })

  const recent = card('Recent evidence', guide.recent.length ? guide.recent.map(capture => {
    const node = recordButton(capture.title, capture.note + ' · Imported ' + date(capture.importedAt || null),
      'recorded', () => open({ kind: 'capture', id: capture.id }))
    node.dataset.capture = capture.id
    return node
  }) : [empty(store.slot('traffic').state === 'available' ? 'No saved capture is retained for this engagement.' :
    'The traffic store is not available.')], { action: button('Traffic', () => go('traffic'), 'text-button', 'chevron') })

  return [card('Engagement path', [callout, steps], { className: 'guide-card', id: 'engagement-path' }),
    el('div', 'overview-grid guide-grid', awaiting, recent)]
}
