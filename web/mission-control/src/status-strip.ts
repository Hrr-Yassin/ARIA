// Always-visible transparency strip: what the engagement is doing, what blocks it, what it has
// spent and what waits for a person. Every chip is read from a backend source the views already
// use, states "unknown" when that source is not loaded, and opens the view that owns the record.
import { campaignAbsence, number, object, rows, text } from './api'
import { badge, el, human, money } from './dom'
import type { Go } from './panels'
import type { MissionStore, View } from './store'

type Chip = { label: string; value: string; state: string; why: string; view: View }

export function statusChips(store: MissionStore): Chip[] {
  const campaignSlot = store.slot('campaign')
  const campaign = store.value('campaign') ?? (campaignSlot.state === 'not_started' ? campaignAbsence.get(store.sid) ?? null : null)
  const campaignState = campaign ? text(campaign.state, 'not_started') : campaignSlot.state === 'not_started' ? 'not_started' : ''

  const policy = store.value('policy')
  const blockers = rows(policy?.engagement_blockers)
  const modelReasons = rows(object(policy?.model)?.reasons)

  const budget = store.value('budget')
  const limits = object(budget?.limits), usage = object(budget?.usage)
  const used = number(usage?.reserved_cost_microusd), max = number(limits?.max_cost_microusd)
  const ratio = used !== null && max ? used / max : null

  const tasks = rows(store.value('team')?.tasks)
  const review = tasks.filter(task => text(task.state) === 'awaiting_review').length

  // Typed tool readiness, as the server computes it (security_tools.intelligence.readiness).
  const readiness = store.value('readiness')
  const tools = rows(readiness?.capabilities)
  const usable = tools.filter(item => item.selectable === true).length
  const contract = text(readiness?.contract), worker = text(readiness?.worker_status)
  const toolChip: Chip = !readiness ? { label: 'Tools', view: 'control', state: 'unknown', value: 'Unknown',
      why: 'Tool readiness is not loaded.' }
    : worker !== 'online' ? { label: 'Tools', view: 'control', state: 'unavailable', value: 'Worker ' + human(worker || 'unknown'),
      why: 'The worker did not answer its capability check, so no tool can be dispatched.' }
    : contract === 'mismatch' ? { label: 'Tools', view: 'control', state: 'blocked', value: 'Contract mismatch',
      why: 'The worker runs a different tool-contract revision and refuses every typed tool. AUTO falls back to plain nmap and curl ' +
        'where the profile permits them. Run the same security_tools revision on the API and the worker to restore typed tools.' }
    : { label: 'Tools', view: 'control', state: usable ? 'available' : 'blocked', value: usable + ' of ' + tools.length + ' usable',
      why: usable ? 'Typed tools the worker advertises and policy permits now. Open Control Center for each reason.'
        : 'No typed tool is usable now. Open Control Center for the reason per tool.' }

  return [
    { label: 'Campaign', view: 'control', state: campaignState || store.slot('campaign').state,
      value: campaignState ? human(campaignState) : 'Unknown',
      why: campaignState ? 'Recorded campaign state. Open Control Center to operate it.' : 'Campaign state is not loaded.' },
    { label: 'Policy', view: 'control', state: !policy ? 'unknown' : blockers.length ? 'blocked' : 'available',
      value: !policy ? 'Unknown' : blockers.length ? blockers.length + ' blocker' + (blockers.length > 1 ? 's' : '') : 'Clear',
      why: !policy ? 'The effective policy is not loaded.' : blockers.length
        ? blockers.map(item => text(item.message, text(item.code))).join(' · ') : 'No engagement-level blocker. Each run is still scope-checked.' },
    { label: 'Model budget', view: 'analytics',
      state: ratio === null ? 'unknown' : modelReasons.length ? 'blocked' : ratio >= 0.9 ? 'failed' : ratio >= 0.7 ? 'pending' : 'available',
      value: ratio === null ? 'Unknown' : money(used) + ' / ' + money(max),
      why: modelReasons.length ? modelReasons.map(item => text(item.message, text(item.code))).join(' · ')
        : ratio === null ? 'Budget accounting is not loaded.' : Math.round(ratio * 100) + '% of the reserved-cost limit is reserved.' },
    toolChip,
    { label: 'Awaiting review', view: 'tasks', state: !store.value('team') ? 'unknown' : review ? 'pending' : 'available',
      value: !store.value('team') ? 'Unknown' : String(review),
      why: !store.value('team') ? 'Task records are not loaded.' : review ? review + ' task(s) need an operator decision.' : 'Nothing waits for review.' }
  ]
}

export function statusStrip(store: MissionStore, go: Go): HTMLElement {
  const strip = el('nav', 'status-strip')
  strip.setAttribute('aria-label', 'Engagement status')
  if (!store.sid) return strip
  for (const chip of statusChips(store)) {
    const item = el('button', 'status-chip', el('small', '', chip.label), badge(chip.state, chip.value))
    item.type = 'button'
    item.title = chip.why
    item.setAttribute('aria-label', chip.label + ': ' + chip.value + '. ' + chip.why)
    item.addEventListener('click', () => go(chip.view))
    strip.append(item)
  }
  return strip
}
