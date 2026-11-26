import { request } from './api'
import { badge, button, card, el, empty, fields, human, labelControl, money, select } from './dom'
import { budgetSummary } from './panels'
import type { MissionStore } from './store'

type Json = Record<string, unknown>
const KINDS: [string, string][] = [
  ['private_lab', 'Private Lab'], ['ctf', 'CTF'], ['authorized_pentest', 'Authorized Pentest'], ['bug_bounty', 'Bug Bounty']]
const EDITABLE_OMIT = new Set(['revision', 'integrity', 'changed_by', 'changed_at', 'reason', 'rules_provenance'])
// Free-text documentation fields; long ones are statements the backend requires at length.
const STATEMENTS = new Set(['ownership_statement', 'challenge_scope', 'rules_text', 'rules_of_engagement', 'testing_restrictions'])
const LISTS: [string, string, string][] = [
  ['targets', 'Targets', 'Hosts, IPs or bounded CIDRs, separated by commas'],
  ['inventory', 'Lab inventory', 'Every lab target must also be listed here'],
  ['exclusions', 'Exclusions', 'Assets that must never be touched'],
  ['ports', 'Ports', 'Leave empty to use the worker ceiling']]
const APPROVALS: [string, string][] = [
  ['red_only', 'Only red-risk operations'], ['sensitive', 'Orange and red operations'], ['all', 'Every operation']]
const SHARING: [string, string][] = [['deny', 'Deny: no data to model providers'], ['redacted_metadata', 'Redacted metadata only']]
const CLASS_LABEL: Record<string, string> = { observe: 'Observe', discover: 'Discover', exploit: 'Exploit' }

const editable = (profile: Json): Json =>
  Object.fromEntries(Object.entries(profile).filter(([key]) => !EDITABLE_OMIT.has(key)))
const clone = (value: Json): Json => JSON.parse(JSON.stringify(value)) as Json
const describeError = (error: unknown) => error instanceof Error ? error.message : 'The request failed.'
const splitList = (value: string) => value.split(/[\s,]+/).map(item => item.trim()).filter(Boolean)
const localTime = (iso: unknown) => {
  const time = new Date(String(iso ?? ''))
  if (!Number.isFinite(time.getTime())) return ''
  return new Date(time.getTime() - time.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}

function list(items: unknown[], render: (item: Json) => HTMLElement[], none: string): HTMLElement {
  if (!items.length) return empty(none)
  const table = el('table', 'table')
  for (const item of items) table.append(el('tr', '', ...render(item as Json).map(cell => el('td', '', cell))))
  return el('div', 'table-scroll', table)
}

export function profilePanel(store: MissionStore, rerender: () => void): HTMLElement {
  const body = el('div', 'stack', empty('Loading authorization profile…'))
  const panel = card('Authorization profile', [body], { id: 'authorization-profile' })
  const sid = store.sid
  if (!sid) {
    body.replaceChildren(empty('Select an engagement to view or configure its authorization profile.'))
    return panel
  }
  // After a save the panel reloads itself: the view cache would otherwise keep the previous policy on screen.
  const load = async (message = '') => {
    try {
      const [view, kinds, presets] = await Promise.all([
        request(`/api/engagements/${encodeURIComponent(sid)}/profile`),
        request('/api/engagements/profile-kinds'),
        request('/api/engagements/profile-presets')])
      if (!panel.isConnected || !view || !presets) return
      body.replaceChildren(...render(sid, view, (kinds?.kinds ?? {}) as Json, presets, saved => { void load(saved); rerender() }, message))
    } catch (error) {
      body.replaceChildren(empty(describeError(error)))
    }
  }
  void load()
  return panel
}

function render(sid: string, view: Json, kinds: Json, presets: Json, saved: (message: string) => void, message: string): HTMLElement[] {
  const profile = (view.profile ?? null) as Json | null
  const restrictions = (view.restrictions ?? {}) as Json
  const enforced = (restrictions.enforced ?? {}) as Json
  const revision = Number(profile?.revision ?? 0)
  const modes = (presets.modes ?? {}) as Record<string, Json>
  const intensities = (presets.intensities ?? {}) as Record<string, Json>
  const classes = (presets.capability_classes ?? {}) as Record<string, string>
  const order = (presets.class_order ?? ['observe', 'discover', 'exploit']) as string[]

  let draft: Json = profile ? editable(profile) : clone(((modes.private_lab?.profiles ?? {}) as Json).standard as Json)
  const summary = profile
    ? el('div', 'policy-summary', badge('active', 'Active'), el('strong', '', human(profile.kind)),
      profile.intensity ? badge(profile.intensity === 'aggressive' ? 'waiting' : 'running', human(profile.intensity) + ' intensity') : null,
      el('span', 'muted', `Revision ${revision} · ${String(profile.changed_by ?? '')} · ${String(profile.reason ?? '')}`))
    : el('p', 'notice', String(restrictions.warning ?? 'No authorization profile is configured.'))
  const restrictionList = profile
    ? fields(Object.entries(enforced).map(([key, value]) => [human(key), Array.isArray(value) ? value.join(', ') || 'None' : String(value ?? 'None')]))
    : empty('Only the legacy engagement scope applies.')

  const modeRow = el('div', 'mode-grid')
  const intensityRow = el('div', 'intensity-row')
  const form = el('div', 'profile-form')
  const capabilityGrid = el('div', 'capability-grid')
  const budgetNote = el('p', 'subtle')
  const requirement = el('p', 'muted')
  const json = el('textarea', 'code-editor')
  json.rows = 14
  json.spellcheck = false
  json.setAttribute('aria-label', 'Profile definition (JSON)')
  const status = el('p', 'muted', message)
  status.setAttribute('role', 'status')

  const kind = () => String(draft.kind)
  const level = () => String(draft.intensity ?? 'standard')
  const allowedClass = () => order.indexOf(String(intensities[level()]?.max_class ?? 'exploit'))

  const choose = (nextKind: string, nextIntensity?: string) => {
    const mode = modes[nextKind] ?? {}
    const target = nextIntensity ?? String(mode.default_intensity ?? 'standard')
    const template = ((mode.profiles ?? {}) as Json)[target] as Json | undefined
    if (!template) return
    const carried = Object.fromEntries(['targets', 'ports'].filter(key => key in draft).map(key => [key, draft[key]]))
    const keep = nextKind === kind() ? draft : (profile && profile.kind === nextKind ? editable(profile) : carried)
    // Switching intensity keeps declared assets and documentation; policy fields follow the preset.
    const preserved = Object.fromEntries(Object.entries(keep).filter(([key]) =>
      !['kind', 'intensity', 'limits', 'permitted_capabilities', 'prohibited_capabilities', 'approval', 'model_sharing'].includes(key)))
    draft = { ...clone(template), ...preserved }
    paint()
  }

  const input = (key: string, label: string, hint = ''): HTMLElement => {
    const statement = STATEMENTS.has(key)
    const control = statement ? el('textarea') : el('input', 'input')
    control.value = String(draft[key] ?? '')
    if (hint) control.placeholder = hint
    control.addEventListener('input', () => { draft[key] = control.value; syncJson() })
    return labelControl(label, control)
  }

  const listInput = (key: string, label: string, hint: string): HTMLElement | null => {
    if (!(key in draft)) return null
    const control = el('input', 'input')
    control.value = ((draft[key] as unknown[]) ?? []).join(', ')
    control.placeholder = hint
    control.addEventListener('input', () => {
      const items = splitList(control.value)
      draft[key] = key === 'ports' ? items.map(Number).filter(Number.isInteger) : items
      syncJson()
    })
    return labelControl(label, control)
  }

  const timeInput = (key: string, label: string): HTMLElement | null => {
    if (!(key in draft)) return null
    const control = el('input', 'input')
    control.type = 'datetime-local'
    control.value = localTime(draft[key])
    control.addEventListener('change', () => {
      const time = new Date(control.value)
      draft[key] = Number.isFinite(time.getTime()) ? time.toISOString() : null
      syncJson()
    })
    return labelControl(label, control)
  }

  const syncJson = () => { json.value = JSON.stringify(draft, null, 2) }

  const paint = () => {
    const mode = modes[kind()] ?? {}
    modeRow.replaceChildren(...KINDS.map(([value, label]) => {
      const spec = modes[value] ?? {}
      const node = el('button', 'mode-card', el('strong', '', String(spec.label ?? label)),
        el('small', '', String(spec.why ?? '')),
        spec.default_model_budget ? badge('available', 'Default budget ' + money((spec.default_model_budget as Json).max_cost_microusd)) : null)
      node.type = 'button'
      node.setAttribute('aria-pressed', String(value === kind()))
      node.dataset.kind = value
      node.addEventListener('click', () => choose(value))
      return node
    }))
    const available = (mode.intensities ?? []) as string[]
    intensityRow.replaceChildren(...Object.entries(intensities).map(([name, spec]) => {
      const node = el('button', 'intensity', el('strong', '', String(spec.label ?? name)),
        el('small', '', `${String(spec.summary ?? '')} Up to ${String(spec.max_operations_per_hour)} operations/hour, ${String(spec.max_timeout_seconds)} s each.`))
      node.type = 'button'
      node.dataset.level = name
      node.disabled = !available.includes(name)
      if (node.disabled) node.title = 'Only available for isolated Lab and CTF profiles'
      node.setAttribute('aria-pressed', String(name === level()))
      node.addEventListener('click', () => choose(kind(), name))
      return node
    }))

    const docs = Object.keys(draft).filter(key => typeof draft[key] === 'string' &&
      !['kind', 'approval', 'model_sharing', 'intensity', 'valid_from', 'valid_until'].includes(key))
    const isolation = draft.isolation as Json | undefined
    const isolationInput = isolation ? (() => {
      const control = el('input', 'input')
      control.value = String(isolation.description ?? '')
      control.placeholder = 'How the lab network is isolated (for example: libvirt isolated network, no route out)'
      control.addEventListener('input', () => { draft.isolation = { network_isolated: true, description: control.value }; syncJson() })
      return labelControl('Network isolation', control)
    })() : null
    const approvals = APPROVALS.filter(([value]) => value !== 'red_only' || kind() === 'private_lab' || kind() === 'ctf')
    form.replaceChildren(
      el('div', 'form-grid', ...LISTS.map(([key, label, hint]) => listInput(key, label, hint)).filter((x): x is HTMLElement => Boolean(x))),
      el('div', 'form-grid', ...docs.map(key => input(key, human(key), STATEMENTS.has(key) ? 'At least 20 characters' : '')),
        isolationInput, timeInput('valid_from', 'Valid from'), timeInput('valid_until', 'Valid until')),
      el('div', 'form-grid',
        labelControl('Human approval required for', select(approvals, String(draft.approval), value => { draft.approval = value; syncJson() })),
        labelControl('Model provider sharing', select(SHARING, String(draft.model_sharing), value => { draft.model_sharing = value; syncJson() }))))

    const permitted = new Set((draft.permitted_capabilities ?? []) as string[])
    const ceiling = allowedClass()
    capabilityGrid.replaceChildren(...Object.entries(classes).map(([capability, kindOf]) => {
      const box = el('input')
      box.type = 'checkbox'
      const blocked = order.indexOf(kindOf) > ceiling || (kind() === 'bug_bounty' && !['curl', 'aria-http'].includes(capability))
      box.checked = permitted.has(capability) && !blocked
      box.disabled = blocked
      box.addEventListener('change', () => {
        const next = new Set((draft.permitted_capabilities ?? []) as string[])
        if (box.checked) next.add(capability); else next.delete(capability)
        draft.permitted_capabilities = [...next].sort()
        syncJson()
      })
      const label = el('label', 'capability' + (blocked ? ' is-blocked' : ''), box, el('span', '', capability),
        el('em', 'class-' + kindOf, CLASS_LABEL[kindOf] ?? kindOf))
      label.title = blocked ? (kind() === 'bug_bounty' ? 'Bug Bounty runs single HTTP requests under the program policy'
        : `Above the ${level()} intensity`) : ''
      return label
    }))
    const spec = (kinds[kind()] ?? {}) as Json
    requirement.textContent = 'Required by the backend: ' + ((spec.required as string[] | undefined) ?? []).join(', ')
    const budget = mode.default_model_budget as Json | null | undefined
    budgetNote.textContent = budget
      ? `Saving a first ${String(mode.label)} profile sets a ${money(budget.max_cost_microusd)} model budget (${String(budget.max_calls)} calls) when this engagement has none. An existing budget is never changed.`
      : 'This mode has no default model budget. Approve one in the model budget panel before AI analysis.'
    syncJson()
  }
  paint()

  const applyJson = button('Apply JSON to form', () => {
    try { draft = JSON.parse(json.value) as Json; status.textContent = 'JSON applied.'; paint() }
    catch { status.textContent = 'The profile definition is not valid JSON.' }
  }, 'button small')
  const reason = el('input', 'input')
  reason.placeholder = 'Reason for this change (recorded in the audit log)'
  reason.setAttribute('aria-label', 'Reason for change')
  const save = button('Save profile', async () => {
    if (!reason.value.trim()) { status.textContent = 'A reason is required.'; return }
    save.disabled = true
    status.textContent = 'Saving…'
    try {
      const result = await request(`/api/engagements/${encodeURIComponent(sid)}/profile`, {
        method: 'POST', data: { expected_revision: revision, reason: reason.value.trim(), profile: draft } })
      const budget = result?.default_model_budget as Json | null | undefined
      saved('Saved. Approvals bound to the previous policy are no longer valid.' +
        (budget ? ` Default model budget set to ${money(budget.max_cost_microusd)}.` : ''))
    } catch (error) {
      status.textContent = describeError(error)
    } finally { save.disabled = false }
  }, 'button primary')

  const denied = list((view.denied_operations as unknown[]) ?? [], item => [
    el('span', '', String(item.at ?? '')), badge('denied', human(item.reason ?? item.code ?? 'denied')),
    el('span', '', String(item.stage ?? '')), el('span', '', String(item.message ?? ''))], 'No denied operations recorded.')
  const history = list((view.history as unknown[]) ?? [], item => [
    el('span', '', String(item.at ?? '')), el('span', '', 'Revision ' + String(item.revision ?? '')),
    el('span', '', human(item.previous_kind ?? 'none') + ' → ' + human(item.kind)),
    el('span', '', String(item.reason ?? '')), el('span', '', String(item.actor ?? ''))], 'No profile changes recorded.')
  const advanced = el('details', 'advanced-json', el('summary', '', 'Advanced: edit as JSON'), json, el('div', 'row', applyJson))

  return [
    el('h3', '', 'Current policy'), summary,
    el('h3', '', 'Enforced restrictions'), restrictionList,
    el('h3', '', 'Mode'), modeRow,
    el('h3', '', 'Testing intensity'), intensityRow,
    el('h3', '', 'Scope and documentation'), form, requirement,
    el('h3', '', 'Permitted tools'), capabilityGrid,
    budgetNote, advanced, reason, el('div', 'row', save), status,
    el('p', 'muted', 'Approval-gated operations wait in Operations → Pending proposals. Chat and agents cannot change this profile.'),
    budgetPanel(sid),
    el('h3', '', 'Denied operations'), denied,
    el('h3', '', 'Policy changes'), history]
}

function budgetPanel(sid: string): HTMLElement {
  const base = `/api/team/${encodeURIComponent(sid)}`
  const body = el('div', 'stack', empty('Loading model budget…'))
  const note = el('p', 'muted', '')
  note.setAttribute('role', 'status')
  const load = async () => {
    try {
      const value = await request(base + '/model-budget')
      if (value) body.replaceChildren(...budgetSummary(value, true))
    } catch (error) { body.replaceChildren(empty(describeError(error))) }
  }
  const refresh = button('Refresh OpenRouter price', async () => {
    refresh.disabled = true
    note.textContent = 'Requesting an authenticated price quote (no model call is billed)…'
    try {
      const quote = await request(base + '/model-tariff/refresh', { method: 'POST' })
      note.textContent = `Quote for ${String(quote?.model ?? '')}: ${String(quote?.microusd_per_million ?? '?')} µUSD per million tokens. ` +
        `Budget tariff: ${String(quote?.tariff_rollover ?? 'unchanged')}.`
      await load()
    } catch (error) { note.textContent = describeError(error) } finally { refresh.disabled = false }
  }, 'button small', 'refresh')
  void load()
  return card('Model budget', [body, el('div', 'row', refresh), note,
    el('p', 'subtle', 'A fresh quote renews the approved tariff automatically only when the price is unchanged or lower. Ceilings never change here.')],
    { id: 'profile-model-budget' })
}
