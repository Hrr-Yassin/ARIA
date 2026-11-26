// Control Center: one place to see what the engagement may do now, why anything is unavailable,
// and to operate the campaign. Every value comes from a backend source; every button maps to a
// route the server declares available (campaign ``controls``) and re-checks on submission.
import { ApiError, campaignAbsence, type Json, number, object, request, rows, strings, text } from './api'
import { badge, button, card, count, date, el, empty, fields, human, icon, labelControl, meter, money, select, status } from './dom'
import {
  adapterLifecycle, campaignControls, campaignGoals, decisionLabels, originLabels, policyDecisions, riskThresholds,
  type CampaignControl, type ErrorOrigin, type PolicyDecision
} from './contracts'
import { budgetSummary, type Detail, type Go } from './panels'
import type { MissionStore } from './store'

type Reason = { code: string; source: string; message: string; remedy: string }
const reasonsOf = (value: unknown): Reason[] => rows(value).map(item => ({
  code: text(item.code), source: text(item.source), message: text(item.message), remedy: text(item.remedy)
})).filter(item => item.code)

function reasonList(reasons: Reason[], emptyText = 'No restriction applies.') {
  if (!reasons.length) return empty(emptyText)
  return el('ul', 'reason-list', ...reasons.map(reason => el('li', 'reason',
    el('span', 'reason-source', human(reason.source)),
    el('div', 'reason-copy', el('strong', '', reason.message || human(reason.code)),
      reason.remedy ? el('small', '', reason.remedy) : null, el('code', '', reason.code)))))
}

/** Circular gauge; the arc animates between server values (motion preference respected in CSS). */
function ring(label: string, value: number | null, max: number | null, caption: string) {
  const size = 92, stroke = 9, radius = (size - stroke) / 2, length = 2 * Math.PI * radius
  const ratio = value !== null && max ? Math.max(0, Math.min(1, value / max)) : 0
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`)
  svg.setAttribute('role', 'img')
  svg.setAttribute('aria-label', label + ': ' + caption)
  const track = document.createElementNS(svg.namespaceURI, 'circle')
  const arc = document.createElementNS(svg.namespaceURI, 'circle')
  for (const circle of [track, arc]) {
    circle.setAttribute('cx', String(size / 2)); circle.setAttribute('cy', String(size / 2))
    circle.setAttribute('r', String(radius)); circle.setAttribute('stroke-width', String(stroke))
  }
  track.setAttribute('class', 'ring-track')
  arc.setAttribute('class', 'ring-value')
  arc.setAttribute('stroke-dasharray', String(length))
  arc.setAttribute('stroke-dashoffset', String(length))
  arc.setAttribute('data-level', ratio >= 0.9 ? 'high' : ratio >= 0.7 ? 'elevated' : 'normal')
  svg.append(track, arc)
  requestAnimationFrame(() => arc.setAttribute('stroke-dashoffset', String(length * (1 - ratio))))
  return el('figure', 'ring', svg, el('figcaption', '', el('strong', '', value !== null && max ? Math.round(ratio * 100) + '%' : '—'),
    el('span', '', label), el('small', '', caption)))
}

function controlTitle(name: CampaignControl) {
  return { start: 'Start campaign', pause: 'Pause campaign', resume: 'Resume campaign', cancel: 'Cancel campaign',
    restart: 'Restart campaign' }[name]
}

function startForm(store: MissionStore, close: () => void) {
  const form = el('form', 'stack start-form')
  const goal = select(campaignGoals.map(value => [value, human(value)]), campaignGoals[0], () => undefined)
  const risk = select([['', 'Server default'], ...riskThresholds.map(value => [value, human(value)] as [string, string])], '', () => undefined)
  const numberInput = (min: number, max: number) => {
    const input = el('input'); input.type = 'number'; input.min = String(min); input.max = String(max); input.placeholder = 'Server default'
    return input
  }
  const steps = numberInput(1, 100), runs = numberInput(1, 50)
  const windowStart = el('input'), windowEnd = el('input')
  for (const input of [windowStart, windowEnd]) { input.type = 'time'; input.step = '60' }
  const objective = el('textarea')
  objective.placeholder = 'Optional bounded objective in your own words'
  const feedback = el('p', 'subtle', 'Unfilled fields keep the server defaults. The server binds the current scope, profile and budget.')
  feedback.setAttribute('role', 'status')
  const submit = el('button', 'button primary', icon('play'), 'Start campaign')
  submit.type = 'submit'
  form.append(el('div', 'filter-grid', labelControl('Goal', goal), labelControl('Approval threshold', risk),
    labelControl('Maximum steps', steps), labelControl('Chained runs (web mapping)', runs),
    labelControl('Window start (server time zone)', windowStart), labelControl('Window end', windowEnd)),
    labelControl('Objective', objective), feedback, submit)
  form.addEventListener('submit', event => {
    event.preventDefault()
    const body: Json = { goal: goal.value }
    if (risk.value) body.auto_risk_threshold = risk.value
    if (steps.value) body.max_steps = Number(steps.value)
    if (runs.value) body.max_runs = Number(runs.value)
    if (windowStart.value) body.window_start = windowStart.value
    if (windowEnd.value) body.window_end = windowEnd.value
    if (objective.value.trim()) body.objective = objective.value.trim()
    close()
    void store.control('start', undefined, body)
  })
  return form
}

function lifecycleCard(store: MissionStore, detail: Detail) {
  const slot = store.slot('campaign')
  const health = store.value('campaign') ?? (slot.state === 'not_started' ? campaignAbsence.get(store.sid) ?? null : null)
  const controls = object(health?.controls)
  const state = text(health?.state, slot.state)
  const progress = object(health?.progress)
  const confirm = (name: CampaignControl) => {
    const close = () => document.querySelector<HTMLDialogElement>('#inspector')?.close()
    if (name === 'start') return detail('Start campaign', [startForm(store, close)])
    const copy: Record<Exclude<CampaignControl, 'start'>, string> = {
      pause: 'Pause gracefully: the step in flight finishes, nothing new is scheduled.',
      resume: 'Resume under the existing scope, approval and budget limits. The server may schedule execution in the next window.',
      cancel: 'Cancel the campaign. Pending worker termination remains visible until it is confirmed.',
      restart: 'Start a new campaign with the previous goal and limits. The current scope, profile and budget are bound afresh.'
    }
    detail(controlTitle(name), [el('p', '', copy[name]), button(controlTitle(name), () => {
      close()
      void store.control(name)
    }, name === 'cancel' ? 'button danger' : 'button primary')], true)
  }
  const available = campaignControls.filter(name => object(controls?.[name])?.allowed === true)
  const refused = campaignControls.filter(name => object(controls?.[name])?.allowed === false)
  const glyph: Record<CampaignControl, string> = { start: 'play', pause: 'pause', resume: 'play', cancel: 'stop', restart: 'restart' }
  const toolbar = el('div', 'toolbar control-toolbar', ...available.map(name => {
    const node = button(controlTitle(name), () => confirm(name), name === 'cancel' ? 'button danger' : 'button primary', glyph[name])
    node.disabled = !!store.action
    node.dataset.control = name
    return node
  }))
  const steps = number(progress?.steps_taken), maxSteps = number(progress?.max_steps)
  return card('Campaign lifecycle', [
    el('div', 'lifecycle-head', badge(state, 'Campaign · ' + human(state)),
      health?.goal ? el('span', 'subtle', 'Goal: ' + human(health.goal)) : null,
      text(object(health?.pause)?.reason) ? el('span', 'subtle', text(object(health?.pause)?.reason)) : null),
    ...(status(slot) && !['available', 'not_started'].includes(slot.state) ? [status(slot)!] : []),
    available.length ? toolbar : empty(controls ? 'No control applies in this state.' : 'Controls appear when the campaign source is available.'),
    steps !== null && maxSteps ? meter('Steps', steps, maxSteps) : el('span', ''),
    refused.length ? el('details', 'refusals', el('summary', '', 'Why other controls are unavailable'),
      fields(refused.map(name => [controlTitle(name), text(object(controls?.[name])?.reason, 'Not available')]))) : el('span', '')
  ], { className: 'lifecycle-card' })
}

function resourceCard(store: MissionStore) {
  const budget = store.value('budget')
  const limits = object(budget?.limits), usage = object(budget?.usage)
  const tasks = rows(store.value('team')?.tasks)
  const policy = store.value('policy')
  const jobs = object(policy?.worker_jobs)
  const byState = (states: string[]) => tasks.filter(task => states.includes(text(task.state))).length
  const finished = byState(['completed', 'analyzed']), total = tasks.length
  const queue = byState(['queued']), running = byState(['running']), review = byState(['awaiting_review']), blocked = byState(['blocked'])
  const health = store.value('campaign')
  const progress = object(health?.progress)
  return card('Resources and progress', [
    el('div', 'ring-grid',
      ring('Model calls', number(usage?.calls), number(limits?.max_calls), count(usage?.calls) + ' of ' + count(limits?.max_calls)),
      ring('Reserved tokens', number(usage?.reserved_tokens), number(limits?.max_tokens), count(usage?.reserved_tokens) + ' of ' + count(limits?.max_tokens)),
      ring('Reserved cost', number(usage?.reserved_cost_microusd), number(limits?.max_cost_microusd),
        money(usage?.reserved_cost_microusd) + ' of ' + money(limits?.max_cost_microusd)),
      ring('Worker slots', number(jobs?.active), number(jobs?.max_active), count(jobs?.active) + ' active of ' + count(jobs?.max_active)),
      ring('Task progress', finished, total || null, total ? finished + ' of ' + total + ' finished' : 'No tasks recorded')),
    el('div', 'queue-strip', ...[['Queued', queue, 'queued'], ['Running', running, 'running'], ['Awaiting review', review, 'awaiting_review'],
      ['Blocked', blocked, 'blocked']].map(([label, value, state]) => el('div', 'queue-cell', badge(state, String(label)), el('strong', '', String(value))))),
    fields([['Campaign steps', number(progress?.steps_taken) !== null ? count(progress?.steps_taken) + ' / ' + count(progress?.max_steps) : 'No campaign recorded'],
      ['Model calls this campaign', count(progress?.model_calls, 'Not recorded')],
      ['Remaining budget', budget ? money(object(object(budget.admission)?.remaining)?.cost_microusd) + ' · ' +
        count(object(object(budget.admission)?.remaining)?.tokens) + ' tokens' : 'Accounting unavailable']])
  ])
}

const profileTiles = (profile: Json): [string, string, string][] => {
  const boundaries = object(profile.boundaries), capabilities = object(profile.capabilities), intensity = object(profile.intensity)
  const approvals = object(profile.approvals), limits = object(profile.limits), sharing = object(profile.data_sharing)
  const budget = object(profile.budget), retention = object(profile.retention), expiration = object(profile.expiration)
  const byRisk = object(approvals?.by_risk)
  const needs = ['green', 'orange', 'red'].filter(risk => byRisk?.[risk] === true)
  const expires = number(expiration?.expires_in_seconds)
  return [
    ['Boundaries', strings(boundaries?.targets).join(', ') || 'No declared target',
      (strings(boundaries?.exclusions).length ? strings(boundaries?.exclusions).length + ' exclusions · ' : '') +
      (strings(boundaries?.ports).length ? 'ports ' + (boundaries?.ports as unknown[]).join(', ') : 'ports within the worker ceiling')],
    ['Capabilities', capabilities?.permitted ? count((capabilities.permitted as unknown[]).length) + ' permitted' : 'Legacy scope rules',
      count(strings(capabilities?.prohibited).length, '0') + ' prohibited · ' + count(strings(capabilities?.blocked_by_owner).length, '0') + ' owner-blocked'],
    ['Intensity', text(intensity?.label, 'Not set'), text(intensity?.summary, 'Profile predates intensity levels')],
    ['Approvals', approvals?.level ? human(approvals.level) : 'Legacy (red risk only)',
      needs.length ? 'Approval for ' + needs.join(', ') + ' risk' : 'No per-operation approval'],
    ['Rate and resources', limits?.max_operations_per_hour ? count(limits.max_operations_per_hour) + ' operations per hour' : 'Worker defaults',
      (number(limits?.operations_last_hour) !== null ? count(limits?.operations_last_hour) + ' in the last hour · ' : '') +
      (limits?.max_timeout_seconds ? count(limits.max_timeout_seconds) + ' s per operation' : 'adapter timeouts')],
    ['Model data sharing', human(sharing?.effective, 'Unknown'), text(sharing?.rule)],
    ['Budget', budget ? money(budget.max_cost_microusd) + ' · ' + count(budget.max_calls) + ' calls' : 'Unavailable',
      'Source: ' + human(budget?.source, 'unknown')],
    ['Artifact retention', retention?.days ? count(retention.days) + ' days' : 'Not set', text(retention?.note)],
    ['Session expiration', expiration?.valid_until ? date(expiration.valid_until) : 'No expiry',
      expires === null ? (expiration?.expired ? 'Expired' : 'Valid while the engagement is active') :
        'Expires in ' + Math.max(0, Math.round(expires / 3600)) + ' h']
  ]
}

function policyCard(store: MissionStore, go: Go) {
  const slot = store.slot('policy')
  const policy = store.value('policy')
  if (!policy) return card('Effective policy', [status(slot) ?? empty('Loading the effective policy…')])
  const profile = object(policy.profile) ?? {}
  const blockers = reasonsOf(policy.engagement_blockers)
  const state = text(profile.state)
  return card('Effective policy', [
    el('div', 'lifecycle-head', badge(state === 'profiled' ? 'active' : state === 'legacy' ? 'stale' : 'denied',
      state === 'profiled' ? human(profile.kind) + ' profile · revision ' + count(profile.revision) : human(state)),
      el('span', 'subtle', 'Evaluated ' + date(policy.evaluated_at) + ' by the enforcing backend')),
    blockers.length ? el('div', 'callout blocked', icon('warning'), el('div', 'callout-copy',
      el('strong', '', 'Engagement-wide restrictions'), reasonList(blockers))) : el('span', ''),
    el('div', 'policy-grid', ...profileTiles(profile).map(([title, value, note]) =>
      el('div', 'policy-tile', el('small', '', title), el('strong', '', value), el('span', '', note)))),
    el('div', 'toolbar', button('Open the profile editor', () => go('settings'), 'button'),
      ...(status(slot) ? [status(slot)!] : []))
  ])
}

function operationsCard(store: MissionStore, detail: Detail, filter: { decision: string }, change: () => void) {
  const policy = store.value('policy')
  const operations = rows(policy?.operations)
  const summary = object(policy?.summary)
  const chips = el('div', 'decision-chips', ...['', ...policyDecisions].map(decision => {
    const label = decision ? decisionLabels[decision as PolicyDecision] + ' · ' + count(summary?.[decision], '0') : 'All · ' + operations.length
    const node = button(label, () => { filter.decision = decision; change() }, 'chip' + (filter.decision === decision ? ' is-selected' : ''))
    node.setAttribute('aria-pressed', String(filter.decision === decision))
    if (decision) node.dataset.state = decision
    return node
  }))
  const visible = operations.filter(item => !filter.decision || item.decision === filter.decision)
  const inspect = (item: Json) => detail(text(item.capability), [
    el('div', 'status-pair', badge(item.decision, decisionLabels[text(item.decision) as PolicyDecision] ?? human(item.decision)),
      badge(item.risk, human(item.risk) + ' risk'), badge(item.class, human(item.class) + ' class')),
    fields([['Tool', text(item.tool)], ['Typed adapter', item.typed === true ? 'Yes' : 'No (legacy command)'],
      ['Specialist role', human(item.role, 'Any')], ['Per-operation approval', item.requires_approval === true ? 'Required' : 'Not required']]),
    el('h3', '', 'Why'), reasonList(reasonsOf(item.reasons), 'Policy permits this capability; each run is still scope-checked.')])
  return card('Operations by policy decision', [
    el('p', 'subtle', 'Each decision is computed by the same rules that enforce execution. Select a row for the reasons and remedies.'),
    chips,
    visible.length ? el('div', 'decision-table', ...visible.map(item => {
      const row = el('button', 'decision-row', el('span', 'decision-name', el('strong', '', text(item.capability)),
        el('small', '', human(item.class) + ' · ' + human(item.risk) + ' risk')),
        el('span', 'decision-why', reasonsOf(item.reasons)[0]?.message ?? 'No restriction'),
        badge(item.decision, decisionLabels[text(item.decision) as PolicyDecision] ?? human(item.decision)))
      row.type = 'button'
      row.addEventListener('click', () => inspect(item))
      return row
    })) : empty(policy ? 'No operation matches this decision.' : 'Waiting for the effective policy.')
  ])
}

function adaptersCard(store: MissionStore, detail: Detail) {
  const slot = store.slot('readiness')
  const report = store.value('readiness')
  const entries = rows(report?.capabilities)
  const policy = new Map(rows(store.value('policy')?.operations).map(item => [text(item.capability), item]))
  const lifecycleSummary = object(report?.lifecycle_summary)
  const steps = ['registered', 'installed', 'available', 'running'] as const
  const reached = (entry: Json) => {
    const stage = text(entry.lifecycle)
    const installed = text(entry.installation) !== 'not_installed'
    return { registered: true, installed, available: stage === 'available' || stage === 'running', running: stage === 'running' }
  }
  const inspect = (entry: Json) => {
    const descriptor = object(entry.descriptor) ?? {}
    const resources = object(descriptor.resources)
    const execution = object(entry.execution)
    detail(text(entry.capability), [
      el('div', 'status-pair', badge(entry.lifecycle, 'Lifecycle · ' + human(entry.lifecycle)),
        badge(entry.installation === 'installed' ? 'available' : entry.installation === 'advertised' ? 'stale' : 'unavailable',
          human(entry.installation)), badge(execution?.state, 'Last run · ' + human(execution?.state))),
      fields([['Readiness', human(entry.status)], ['Validated version', text(entry.validated_version, 'None')],
        ['Declared by worker', text(entry.declared_version, 'Not reported')], ['Image', text(entry.image_id, 'Not pinned')],
        ['Input contract', text(descriptor.input_schema) + ' (' + strings(descriptor.input_fields).join(', ') + ')'],
        ['Output contract', text(descriptor.output_schema)], ['Timeout', count(descriptor.timeout_seconds) + ' s'],
        ['Resource envelope', human(descriptor.resource_envelope) + (resources ? ' · ' + count(resources.memory_mib) + ' MiB, ' +
          count(resources.pids) + ' processes, ' + count(resources.cpus) + ' CPU' : '')],
        ['Last job', execution?.job_id ? text(execution.job_state) + ' · ' + date(execution.started_at) +
          (number(execution.exit_code) !== null ? ' · exit ' + execution.exit_code : '') : 'No job in this engagement'],
        ['Known limitation', text(entry.limitation, 'None recorded')]]),
      el('h3', '', 'Policy decision'),
      policy.get(text(entry.capability)) ? reasonList(reasonsOf(policy.get(text(entry.capability))!.reasons),
        'Policy and runtime both permit this adapter.') : empty('The effective policy is unavailable.')])
  }
  return card('Adapter lifecycle', [
    el('p', 'subtle', 'A Python contract alone is only registered. Installed means the worker advertises a pinned image; available means readiness accepts it for this engagement; running means an unfinished job exists.'),
    el('div', 'lifecycle-legend', ...adapterLifecycle.map(stage => badge(stage, human(stage) + ' · ' + count(lifecycleSummary?.[stage], '0')))),
    ...(status(slot) ? [status(slot)!] : []),
    entries.length ? el('div', 'adapter-grid', ...entries.map(entry => {
      const progress = reached(entry)
      const node = el('button', 'adapter-row', el('span', 'decision-name', el('strong', '', text(entry.tool)),
        el('small', '', text(entry.capability))),
        el('ol', 'stage-track', ...steps.map(step => {
          const item = el('li', progress[step] ? 'is-reached' : '', step === 'installed' ? 'Installed' : human(step))
          if (text(entry.lifecycle) === step || (step === 'installed' && text(entry.lifecycle) === 'unavailable')) item.classList.add('is-current')
          return item
        })),
        badge(object(entry.execution)?.state, human(object(entry.execution)?.state)))
      node.type = 'button'
      node.dataset.lifecycle = text(entry.lifecycle)
      node.addEventListener('click', () => inspect(entry))
      return node
    })) : empty(report ? 'No typed adapter is registered.' : 'Waiting for adapter readiness.')
  ])
}

function providerCard(store: MissionStore, detail: Detail) {
  const policy = store.value('policy')
  const model = object(policy?.model)
  const quotes = store.value('quotes')
  const accounting = store.value('budget')
  const selection = object(quotes?.configured_selection) ?? object(accounting?.configured_selection)
  const quote = object(object(quotes?.tariff_quotes)?.[text(selection?.model)])
  const approved = rows(object(quotes?.limits)?.tariffs).find(item => item.model === selection?.model)
  const attempts = rows(accounting?.attempts).slice(-8).reverse()
  const feedback = el('p', 'subtle')
  feedback.setAttribute('role', 'status')
  const refresh = button('Refresh provider quote', async () => {
    if (!store.sid) return
    refresh.disabled = true
    feedback.textContent = 'Requesting an authenticated quote…'
    try {
      const fresh = await request('/api/team/' + encodeURIComponent(store.sid) + '/model-tariff/refresh', { method: 'POST' })
      feedback.textContent = 'Quote received: ' + text(fresh?.tariff_rollover, 'stored for approval') + '.'
      await Promise.all([store.load('quotes', true), store.load('policy', true), store.load('budget', true)])
    } catch (error) {
      feedback.textContent = error instanceof ApiError ? error.message : 'The quote could not be refreshed.'
    } finally { refresh.disabled = false }
  }, 'button', 'refresh')
  const endpoints = rows(quote?.endpoint_prices)
  return card('Model provider', [
    el('div', 'lifecycle-head', badge(model?.decision === 'allowed' ? 'available' : model?.decision ?? 'unavailable',
      model?.decision === 'allowed' ? 'Calls admitted (subject to request size)' : 'Calls ' + human(model?.decision, 'unavailable')),
      el('span', 'mono', text(selection?.provider, 'provider') + ' / ' + text(selection?.model, 'model'))),
    reasonList(reasonsOf(model?.reasons), 'No budget, tariff or sharing rule blocks model calls.'),
    el('h3', '', 'Approved route'),
    quote ? fields([['Endpoints (in order)', strings(quote.endpoints).join(' → ') || text(quote.endpoint)],
      ['Price ceilings (USD per million)', text(quote.input_usd_per_million) + ' input · ' + text(quote.output_usd_per_million) + ' output'],
      ['Conservative rate', count(quote.microusd_per_million) + ' µUSD per million tokens'],
      ['Approved tariff', approved ? count(approved.microusd_per_million) + ' µUSD per million (quote ' + text(approved.quote_id).slice(0, 8) + ')' : 'Not approved'],
      ['Reported model aliases', text(quote.canonical_slug, 'Exact identifier only')], ['Quote expires', date(quote.expires_at)]]) :
      empty('No provider quote is stored for the configured model.'),
    endpoints.length > 1 ? el('div', 'route-strip', ...endpoints.map((item, index) => el('span', 'route-hop',
      el('strong', '', String(index + 1)), text(item.endpoint), el('small', '', text(item.input_usd_per_million) + ' / ' + text(item.output_usd_per_million))))) : el('span', ''),
    el('div', 'toolbar', refresh), feedback,
    el('h3', '', 'Recent attempts'),
    attempts.length ? el('div', 'attempt-list', ...attempts.map(row => {
      const origin = text(row.error_origin) as ErrorOrigin | ''
      const node = el('button', 'decision-row', el('span', 'decision-name', el('strong', '', human(row.state)),
        el('small', '', date(row.timestamp))),
        el('span', 'decision-why', row.error_code ? text(row.error_code) + (origin ? ' · ' + originLabels[origin] : '') : 'Completed'),
        badge(origin ? (origin === 'provider' ? 'failed' : 'blocked') : row.state, origin ? originLabels[origin] : human(row.state)))
      node.type = 'button'
      node.addEventListener('click', () => detail('Model attempt', [fields([
        ['State', human(row.state)], ['Error', text(row.error_code, 'None')], ['Failure origin', origin ? originLabels[origin] : 'None'],
        ['Reported model', text(row.provider_reported_model, 'Not reported')], ['Reserved tokens', count(row.reserved_tokens)],
        ['Reported tokens', count(row.reported_tokens, 'Unknown')], ['Reported cost', money(row.reported_cost_microusd)],
        ['Provider attempt', count(object(row.timings)?.provider_attempt_ms, 'Not measured') + ' ms']])]))
      return node
    })) : empty('No model attempt recorded for this engagement.')
  ])
}

/** Bug Bounty workflow: program metadata, scope review, activation, request budget, evidence and reports. */
function programCard(store: MissionStore, go: Go, detail: Detail) {
  const program = store.value('program')
  const status = object(program?.policy)
  const history = rows(program?.history)
  const policy = store.value('policy')
  const profile = object(policy?.profile)
  const state = text(status?.state, 'unactivated')
  if (profile?.kind !== 'bug_bounty' && !history.length && state === 'unactivated') return null
  const latest = (type: string) => [...history].reverse().find(item => item.type === type)
  const snapshot = object(latest('program_policy_snapshot')?.data)
  const review = object(latest('program_policy_review')?.data)
  const activation = object(latest('program_policy_activation')?.data)
  const ledger = store.value('team')
  const evidence = rows(ledger?.evidence).length, findings = rows(ledger?.verification_findings).length
  const drafts = rows(ledger?.report_drafts).length
  const programReasons = rows(policy?.operations).flatMap(item => reasonsOf(item.reasons))
    .filter(reason => reason.source === 'program')
  const steps: [string, boolean, string][] = [
    ['Imported', !!snapshot, snapshot ? 'Revision ' + count(snapshot.revision) + ' · ' + date(snapshot.imported_at) : 'Import the program policy text'],
    ['Reviewed', text(review?.decision) === 'reviewed', review ? human(review.decision) + ' · ' + date(review.reviewed_at) : 'Review each rule quote'],
    ['Activated', state === 'active', state === 'suspended' ? 'Suspended: a newer revision needs review' : human(state)],
    ['Profile bound', profile?.kind === 'bug_bounty', profile?.kind === 'bug_bounty' ? 'Revision ' + count(profile.revision) : 'Save a Bug Bounty profile'],
    ['Testing', number(status?.requests_used) !== null && Number(status?.requests_used) > 0,
      number(status?.request_limit) === null ? 'Request budget is set at activation' :
        count(status?.requests_used, '0') + ' of ' + count(status?.request_limit) + ' requests'],
    ['Report', drafts > 0, drafts ? count(drafts) + ' draft' + (drafts === 1 ? '' : 's') : 'No draft yet']
  ]
  const rules = object(snapshot?.rules)
  const categories = rules ? Object.entries(rules).map(([name, quotes]) => [human(name), count(rows(quotes).length, '0') + ' quoted rules'] as [string, string]) : []
  return card('Bug Bounty program', [
    el('ol', 'program-steps', ...steps.map(([label, done, note]) => el('li', done ? 'is-done' : '', el('strong', '', label), el('small', '', note)))),
    fields([['Program', text(snapshot?.name, 'Not imported')], ['Program type', human(snapshot?.program_type, 'Unknown')],
      ['Source verified', snapshot ? (snapshot.source_verified === true ? 'Yes' : 'No (researcher supplied)') : '—'],
      ['Content SHA-256', text(snapshot?.content_sha256).slice(0, 16) || '—'],
      ['Activation record', activation ? 'Activation ' + text(activation.activation_id).slice(0, 8) + ' · snapshot ' +
        text(activation.snapshot_id).slice(0, 8) : 'Not activated'],
      ['Next request window', status?.next_request_at ? date(status.next_request_at) : status?.backoff_until ? 'Backoff until ' + date(status.backoff_until) : 'No pacing delay'],
      ['Evidence · findings', count(evidence, '0') + ' saved · ' + count(findings, '0') + ' verification records']]),
    number(status?.request_limit) !== null ? meter('Program request budget', status?.requests_used, status?.request_limit) : el('span', ''),
    programReasons.length ? el('div', 'callout blocked', icon('warning'), el('div', 'callout-copy',
      el('strong', '', 'Program rules block execution'), reasonList([...new Map(programReasons.map(item => [item.code, item])).values()]))) : el('span', ''),
    categories.length ? el('details', 'refusals', el('summary', '', 'Quoted rule categories in the latest snapshot'), fields(categories)) : el('span', ''),
    el('div', 'toolbar', button('Review program rules in the workspace', () => go('workspace'), 'button'),
      button('Evidence and report drafts', () => go('investigation'), 'button'),
      snapshot ? button('Show program policy text', () => detail(text(snapshot.name, 'Program policy'),
        [el('pre', 'policy-text', text(snapshot.source_text, 'No text stored'))]), 'button') : el('span', ''))
  ], { className: 'program-card' })
}

export function control(store: MissionStore, detail: Detail, go: Go, filter: { decision: string }, change: () => void) {
  const budget = store.value('budget')
  const program = programCard(store, go, detail)
  return [
    el('div', 'split-grid', lifecycleCard(store, detail), resourceCard(store)),
    ...(program ? [program] : []),
    policyCard(store, go),
    el('div', 'split-grid', operationsCard(store, detail, filter, change), adaptersCard(store, detail)),
    el('div', 'split-grid', providerCard(store, detail),
      card('Model budget and admission', budget ? budgetSummary(budget, true) : [status(store.slot('budget')) ?? empty('Loading accounting…')]))
  ]
}
