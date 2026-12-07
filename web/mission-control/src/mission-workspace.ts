import './mission.css'
import './mission-workspace.css'
import { ApiError, read, request, signIn, token } from './api'
import { badge, button, count, date, el, empty, fields, human, icon, labelControl, link, money, select } from './dom'
import { number, object, rows, strings, text, type Json } from './values'

const panels = [
  ['conversation', 'Conversation', 'workspace', 0], ['objectives', 'Objectives', 'tasks', 0],
  ['evidence', 'Evidence', 'investigation', 0], ['reviews', 'Review decisions', 'shield', 0],
  ['asset', 'World model', 'asset-graph', 1], ['reasoning', 'Reasoning graph', 'exploration-graph', 1],
  ['settings', 'Mission settings', 'settings', 0], ['worker', 'Worker status', 'settings', 1],
  ['events', 'Event log', 'events', 2],
] as const
type Panel = typeof panels[number][0]
type Graph = 'asset' | 'reasoning' | 'evidence'
const profiles: [string, string][] = [
  ['assistance', 'General assistance'], ['audit', 'Audit'], ['private_lab', 'Private lab'],
  ['ctf', 'CTF'], ['authorized_pentest', 'Authorized pentest'], ['bug_bounty', 'Bug bounty'],
]
const roles: [string, string][] = [['planner', 'Planner'], ['investigator', 'Investigator'], ['reviewer', 'Reviewer']]
const eventNames: Record<string, string> = {
  mission_created: 'Mission created',
  conversation_message: 'Conversation updated', conversation_review_started: 'Review started',
  evidence_catalogued: 'Evidence catalogued',
  document_attached: 'Document attached',
  configure: 'Model configured', context_updated: 'Context saved', objective_revised: 'Objective revised',
  discussion_added: 'Note added', review_decided: 'Review decision recorded', mission_paused: 'Mission paused',
  mission_resumed: 'Mission resumed', mission_cancelled: 'Mission cancelled',
  mission_completed: 'Mission completed', mission_reopened: 'Mission reopened',
  analysis_requested: 'Analysis requested', analysis_recorded: 'Analysis recorded', analysis_failed: 'Analysis failed',
  analysis_objective_adopted: 'Objective adopted from analysis',
  archive_integrity_requested: 'Archive integrity check requested',
  analysis_reconciled: 'Analysis reconciled', objective_checked: 'Objective checked', review_plan_prepared: 'Review plan prepared',
  review_inputs_changed: 'Evidence conflict reopened review',
  review_reasoning_changed: 'Linked research changed',
  review_plan_rebuild_settled: 'Plan revision settled',
}
const parameters = new URLSearchParams(location.search)
let sid = parameters.get('sid') ?? ''
let view: Panel = panels.find(([id]) => id === parameters.get('view'))?.[0] ?? 'conversation'
let density = ['0', '1', '2'].includes(localStorage.getItem('aria.cognition.detail') ?? '') ?
  Number(localStorage.getItem('aria.cognition.detail')) : 0
density = Math.max(density, panels.find(([id]) => id === view)?.[3] ?? 0)
let missions: Json[] = []
let snapshot: Json | null = null
let missionsReady = false
let missionScope = new AbortController()
let panelScope = new AbortController()
let actionPending = false
let refreshPending = false
let eventTimer: number | undefined
let eventRead: AbortController | undefined
let eventLog: { records: HTMLElement; cursor: number; hasMore: boolean; loading: boolean } | undefined
let retry: { signature: string; id: string } | null = null
let conversationRetry: { signature: string; id: string; expected: number } | null = null
let openingRetry: { text: string; id: string } | null = null
let draft = ''
let returnFocus: HTMLElement | null = null

const app = document.querySelector<HTMLElement>('#app')!
const panel = el('div', 'mw-panel-body')
const heading = el('h2', 'mw-panel-heading')
heading.tabIndex = -1
const missionTitle = el('h1')
const missionBadge = el('span', 'mw-mission-state')
const lifecycle = el('div', 'mw-actions')
const nav = el('nav', 'mw-nav')
nav.setAttribute('aria-label', 'Mission Workspace sections')
const notice = el('p', 'mw-notice')
notice.setAttribute('role', 'status')
notice.hidden = true
const feedNotice = el('p', 'mw-notice', 'Live updates are interrupted. ARIA will retry.')
feedNotice.setAttribute('role', 'status')
feedNotice.hidden = true
const missionPicker = el('select')
const titleLink = link('Mission Control', '/dashboard', 'mw-return')
const themeToggle = button('Switch to light theme', toggleTheme)
const detail = select([['0', 'Simple'], ['1', 'Assisted'], ['2', 'Expert']], String(density), value => {
  density = Number(value)
  localStorage.setItem('aria.cognition.detail', value)
  if ((panels.find(([id]) => id === view)?.[3] ?? 0) > density) return go('conversation')
  render()
})
const editor = el('dialog', 'mw-dialog')
const editorTitle = el('h2')
editorTitle.id = 'mw-editor-title'
editor.setAttribute('aria-labelledby', editorTitle.id)
const editorBody = el('div', 'mw-dialog-body')
const editorNotice = el('p', 'mw-notice')
editorNotice.setAttribute('role', 'alert')
editor.append(el('header', 'mw-dialog-top', editorTitle, button('Close dialog', () => editor.close())), editorBody, editorNotice)
editor.addEventListener('close', () => {
  if (editor.open) return
  editorBody.replaceChildren()
  if (returnFocus?.isConnected) returnFocus.focus()
  scheduleEventRead()
})
const sync = button('Refresh', () => void refresh(), 'button', 'refresh')
const createMission = button('New mission', () => {
  view = 'conversation'
  void choose('').then(() => panel.querySelector('textarea')?.focus())
}, 'button', 'plus')
const navigation = el('aside', 'mw-sidebar',
  el('div', 'mw-brand', el('span', 'brand-mark', icon('shield')), el('strong', '', 'ARIA'), el('small', '', 'Mission Workspace')),
  labelControl('Current mission', missionPicker), createMission, nav, titleLink)
const main = el('main', 'mw-main',
  el('header', 'mw-top', labelControl('Detail level', detail), themeToggle, sync),
  el('div', 'mw-heading', el('div', '', missionBadge, missionTitle), lifecycle),
  notice, feedNotice, el('section', 'mw-board', heading, panel))
main.id = 'mission-content'
main.tabIndex = -1
app.append(el('div', 'mw-shell', navigation, main), editor)
document.title = 'ARIA · Mission Workspace'
applyTheme()
missionPicker.addEventListener('change', () => { if (missionPicker.value) void choose(missionPicker.value) })
document.addEventListener('visibilitychange', () => {
  if (document.hidden) eventRead?.abort()
  scheduleEventRead(0)
})
window.addEventListener('popstate', () => {
  const next = new URLSearchParams(location.search)
  const id = next.get('sid') ?? ''
  const target = panels.find(([panelId, , , level]) => panelId === next.get('view') && level <= density)?.[0]
  view = target ?? 'conversation'
  if (id !== sid) void choose(id, 'none')
  else render()
})

function applyTheme() {
  const theme = localStorage.getItem('aria.cognition.theme') ?? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
  document.documentElement.dataset.theme = theme
  themeToggle.textContent = theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme'
}
function toggleTheme() {
  localStorage.setItem('aria.cognition.theme', document.documentElement.dataset.theme === 'light' ? 'dark' : 'light')
  applyTheme()
}
function writeLocation(operation: 'push' | 'replace' | 'none') {
  if (operation === 'none') return
  const query = new URLSearchParams()
  if (sid) query.set('sid', sid)
  if (view !== 'conversation') query.set('view', view)
  const url = '/mission-workspace' + (query.size ? '?' + query : '')
  history[operation === 'replace' ? 'replaceState' : 'pushState'](null, '', url)
}
function go(next: Panel) {
  const level = panels.find(([id]) => id === next)?.[3] ?? 0
  if (level > density) {
    density = level
    detail.value = String(level)
    localStorage.setItem('aria.cognition.detail', detail.value)
  }
  if (next !== view) { view = next; writeLocation('push') }
  message()
  render()
  heading.focus()
}
function message(value = '') {
  notice.hidden = !value
  notice.textContent = value
}
function showError(error: unknown, target: HTMLElement = notice) {
  target.hidden = false
  target.textContent = error instanceof Error ? error.message : 'Unable to read the mission.'
}
function path(suffix = '') {
  return '/api/mission/' + encodeURIComponent(sid) + '/cognition' + suffix
}
async function loadMissions() {
  missions = rows((await read('sessions', ''))?.sessions)
  const options = missions.map(record => {
    const option = el('option', '', text(record.name, 'Unnamed mission'))
    option.value = text(record.session_id)
    return option
  })
  const placeholder = el('option', '', 'Choose a mission')
  placeholder.value = ''
  placeholder.disabled = true
  missionPicker.replaceChildren(placeholder, ...options)
}
async function choose(id: string, historyMode: 'push' | 'replace' | 'none' = 'push') {
  window.clearTimeout(eventTimer)
  eventRead?.abort()
  eventRead = undefined
  missionScope.abort()
  panelScope.abort()
  missionScope = new AbortController()
  if (editor.open) editor.close()
  sid = id
  missionPicker.value = missions.some(record => record.session_id === sid) ? sid : ''
  titleLink.href = '/dashboard' + (sid ? '?sid=' + encodeURIComponent(sid) : '')
  snapshot = null
  draft = ''
  retry = null
  conversationRetry = null
  actionPending = false
  refreshPending = false
  feedNotice.hidden = true
  message()
  writeLocation(historyMode)
  render()
  if (sid) await refresh()
  scheduleEventRead()
}
async function fetchSnapshot(signal: AbortSignal) {
  const record = await request(path(), { signal })
  if (!record || record.session_id !== sid || !Number.isSafeInteger(record.revision) ||
      !Number.isSafeInteger(record.event_cursor) || Number(record.event_cursor) < 0 ||
      !['draft', 'active', 'paused', 'cancelled', 'completed'].includes(text(record.status))) {
    throw new Error('The API returned an invalid mission snapshot.')
  }
  return record
}
async function refresh(background = false) {
  if (!sid || actionPending || refreshPending) return false
  const { signal } = missionScope
  const previous = snapshot
  if (!background) {
    refreshPending = true
    renderHeader()
    message()
  }
  try {
    const record = await fetchSnapshot(signal)
    if (signal.aborted || (background && (refreshPending || snapshot !== previous || eventReadBlocked()))) return false
    snapshot = record
    if (background && view === 'events' && eventLog) {
      renderHeader()
      if (!eventLog.hasMore && !eventLog.loading) void events(eventLog.cursor, eventLog.records)
    } else render()
    if (!background) scheduleEventRead()
    return true
  } catch (error) {
    if (!signal.aborted && !background) {
      showError(error)
      panel.replaceChildren(empty('Mission data is unavailable. Select Refresh to try again.'))
    }
    return false
  } finally {
    if (!signal.aborted && !background) { refreshPending = false; renderHeader() }
  }
}

function eventReadBlocked() {
  return document.hidden || editor.open || actionPending ||
    Boolean(document.activeElement?.matches('.mw-panel-body textarea:not(.mw-composer textarea), .mw-panel-body input, .mw-panel-body select'))
}

function scheduleEventRead(delay = 4000) {
  window.clearTimeout(eventTimer)
  if (snapshot && !document.hidden) eventTimer = window.setTimeout(() => void readCommittedEvents(), delay)
}

async function readCommittedEvents() {
  if (eventRead) return
  if (!snapshot || refreshPending || eventReadBlocked()) return scheduleEventRead()
  const scope = missionScope
  const previous = snapshot
  const read = new AbortController()
  eventRead = read
  let delay = 4000
  let pollAgain = true
  try {
    const page = await request(path('/events?limit=1&after=' + previous.event_cursor), { signal: read.signal })
    if (read.signal.aborted || scope.signal.aborted || snapshot !== previous || eventReadBlocked()) return
    if (!page || !Array.isArray(page.events) || !Number.isSafeInteger(page.cursor)) throw new Error('Invalid event page')
    feedNotice.hidden = true
    if (page.events.length) {
      if (!(await refresh(true))) delay = 8000
    } else if (view === 'events' && eventLog && !eventLog.hasMore && !eventLog.loading &&
               eventLog.cursor < Number(previous.event_cursor)) void events(eventLog.cursor, eventLog.records)
  } catch (error) {
    delay = 8000
    if (error instanceof ApiError && [401, 403, 404].includes(error.status)) {
      pollAgain = false
      if (!scope.signal.aborted && !read.signal.aborted) showError(error)
    } else if (!scope.signal.aborted && !read.signal.aborted) feedNotice.hidden = false
  } finally {
    if (eventRead === read) {
      eventRead = undefined
      if (pollAgain) scheduleEventRead(delay)
    }
  }
}
function renderNav() {
  nav.replaceChildren(...panels.filter(([, , , level]) => level <= density).map(([id, label, glyph]) => {
    const item = button(label, () => go(id), 'mw-nav-item', glyph)
    if (id === view) item.setAttribute('aria-current', 'page')
    item.disabled = !sid
    return item
  }))
}
function renderHeader() {
  const state = text(snapshot?.status)
  const blockers = strings(snapshot?.completion_blockers)
  const name = text(missions.find(record => record.session_id === sid)?.name)
  missionTitle.textContent = object(snapshot?.intake) ? 'Evidence review' : name || (sid ? 'Mission' : 'Mission Workspace')
  missionBadge.replaceChildren(state === 'completed' && blockers.length ? badge('stale', 'Completion needs review')
    : state ? badge(state) : el('span', 'mw-state-empty', sid ? 'Saved investigation' : 'Your investigations'))
  if (snapshot?.review_only === true) missionBadge.append(el('span', 'mw-state-empty', 'Review only'))
  createMission.disabled = !missionsReady || actionPending
  missionPicker.disabled = !missionsReady || actionPending || missions.length === 0
  sync.disabled = !sid || actionPending || refreshPending
  panel.inert = actionPending || refreshPending
  lifecycle.replaceChildren(
    ...(state === 'active' ? [button('Pause', () => void mutate('mission_paused'), 'button', 'pause')] : []),
    ...(state === 'paused' ? [button('Resume', () => void mutate('mission_resumed'), 'button', 'play')] : []),
    ...(snapshot?.review_only === true && ['draft', 'active'].includes(state) && !blockers.length
      ? [button('Complete mission', completeMission, 'button primary')] : []),
    ...(state === 'completed' && blockers.length ? [button('Reopen for review',
      () => void mutate('mission_reopened'), 'button primary')] : []),
    ...(state && !['cancelled', 'completed'].includes(state) ? [button('Cancel mission', cancelMission, 'button danger')] : []),
  )
  for (const control of lifecycle.querySelectorAll('button')) control.disabled = actionPending || refreshPending
}
function render() {
  const active = document.activeElement
  const composer = active instanceof HTMLTextAreaElement && active.matches('.mw-composer textarea') ? active : null
  panelScope.abort()
  panelScope = new AbortController()
  eventLog = undefined
  renderNav()
  renderHeader()
  heading.textContent = sid ? panels.find(([id]) => id === view)![1] : 'Start an investigation'
  if (!sid) return panel.replaceChildren(
    missionsReady ? el('div', 'mw-start',
      el('p', 'mw-lead', 'Describe what you want to learn from your saved security evidence. Include a registered asset if it belongs in the review.'),
      messageComposer(true),
      density > 0 ? button('Create a blank mission', newBlankMission) : null) : empty('Loading missions…'))
  if (!snapshot) return panel.replaceChildren(empty('Loading mission…'))
  if (view === 'conversation') {
    panel.replaceChildren(object(snapshot.intake) ? guidedConversation() : conversation())
    if (composer && !actionPending) {
      const next = panel.querySelector<HTMLTextAreaElement>('.mw-composer textarea')
      next?.focus({ preventScroll: true })
      next?.setSelectionRange(composer.selectionStart, composer.selectionEnd)
    }
  }
  else if (view === 'objectives') panel.replaceChildren(objectives())
  else if (view === 'settings') panel.replaceChildren(configuration())
  else if (view === 'worker') panel.replaceChildren(workerInventory())
  else if (view === 'reviews') panel.replaceChildren(reviews())
  else if (view === 'events') void events()
  else void graph(view)
}

function workerInventory() {
  const { signal } = panelScope
  const content = el('div', 'mw-records')
  const status = el('p', 'subtle', 'Check the Fedora registry against the Kali worker’s reported inventory.')
  status.setAttribute('role', 'status')
  const check = button('Check worker inventory', () => void load())

  async function load() {
    check.disabled = true
    content.replaceChildren()
    status.textContent = 'Checking worker inventory…'
    try {
      const record = await read('toolRegistry', sid, signal)
      if (signal.aborted) return
      const worker = object(record?.worker)
      if (!worker) throw new Error('The worker inventory response is unavailable.')
      const online = worker.status === 'online'
      status.textContent = ''
      content.append(el('section', 'mw-record', el('h3', '', 'Worker availability'), fields([
        ['Availability', human(worker.status)], ['Observed at', date(worker.observed_at)],
        ['Adapter contract', human(worker.typed_contract_status)],
        ...(online ? [['Protocol', 'Jobs v1'] as [string, string]] : []),
        ['Runtime execution', 'Unverified'],
      ]), online ? null : el('p', 'subtle', workerRecovery(text(worker.status)))))
      for (const item of rows(record?.typed_adapters)) {
        const advertised = online && item.worker_available === true
        const state = online ? advertised ? 'Advertised by worker' : 'Absent from worker inventory' : 'Availability unknown'
        const timeout = number(item.timeout_seconds)
        content.append(el('details', 'mw-record', el('summary', '', text(item.tool) + ' · ' + state), fields([
          ['Capability', text(item.capability)], ['Risk', human(item.risk)],
          ['Declared version', text(item.declared_version, 'Unknown')],
          ['Pinned image', advertised ? human(item.image_status) : 'Unknown'],
          ['Timeout', timeout === null ? 'Unknown' : timeout + ' s'],
          ['Authorization', 'Action-specific human approval required'],
        ])))
      }
    } catch (error) {
      if (!signal.aborted) {
        status.textContent = ''
        showError(error, content)
      }
    } finally {
      if (!signal.aborted) check.disabled = false
    }
  }
  return el('section', 'mw-records', el('div', 'mw-actions', check), status, content)
}
function workerRecovery(state: string) {
  return state === 'not_configured'
    ? 'The Kali worker endpoint is missing. Set KALI_AGENT_URL in the server configuration, then check inventory again.'
    : 'The Control Plane could not reach the Kali worker. Check that the VM and its worker service are running, then retry.'
}

function dialog(title: string, contents: HTMLElement) {
  returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
  editorTitle.textContent = title
  editorNotice.textContent = ''
  editorNotice.hidden = true
  editorBody.replaceChildren(contents)
  editor.showModal()
}
function input(type = 'text', value = '', limit = 500) {
  const node = el('input')
  node.type = type
  node.value = value
  node.maxLength = limit
  return node
}
function multiline(value = '', limit = 4000, height = 3) {
  const node = el('textarea')
  node.value = value
  node.maxLength = limit
  node.rows = height
  return node
}
function values(value: string) { return value.split(/\r?\n/).map(item => item.trim()).filter(Boolean) }
function form(label: string, children: HTMLElement[], save: () => Promise<boolean>) {
  const node = el('form', 'mw-form', ...children)
  const submit = el('button', 'button primary', label)
  submit.type = 'submit'
  node.append(el('div', 'mw-actions', submit))
  node.addEventListener('submit', async event => {
    event.preventDefault()
    submit.disabled = true
    try { await save() }
    finally { submit.disabled = false }
  })
  return node
}

function newBlankMission() {
  if (!missionsReady) return
  const name = input('text', '', 100)
  name.required = true
  let attempt: { name: string; id: string } | null = null
  dialog('New mission', form('Create mission', [labelControl('Mission name', name)], async () => {
    editorNotice.hidden = true
    try {
      const title = name.value.trim()
      if (attempt?.name !== title) attempt = { name: title, id: crypto.randomUUID() }
      const record = await request('/api/mission/cognition/sessions', {
        method: 'POST', data: { name: title, request_id: attempt.id },
      })
      const created = text(record?.session_id)
      if (!record || !created) throw new Error('The API returned an invalid mission identity.')
      rememberMission(record, created)
      view = 'conversation'
      await choose(created)
      return true
    } catch (error) { showError(error, editorNotice); return false }
  }))
}

function rememberMission(record: Json, id: string) {
  if (missions.some(mission => mission.session_id === id)) return
  missions = [...missions, record]
  const option = el('option', '', text(record.name, 'Evidence review'))
  option.value = id
  missionPicker.prepend(option)
}

async function openConversation(value: string) {
  if (actionPending || !value) return
  if (openingRetry?.text !== value) openingRetry = { text: value, id: crypto.randomUUID() }
  const { signal } = missionScope
  actionPending = true
  renderHeader()
  message('Preparing your review…')
  try {
    const record = await request('/api/mission/cognition/conversations', {
      method: 'POST', data: { message: value, request_id: openingRetry.id }, signal,
    })
    const id = text(record?.session_id)
    if (!record || !id) throw new Error('The API returned an invalid mission identity.')
    if (signal.aborted) return
    rememberMission(record, id)
    openingRetry = null
    await choose(id)
    heading.focus({ preventScroll: true })
  } catch (error) { if (!signal.aborted) showError(error) }
  finally { if (!signal.aborted) { actionPending = false; renderHeader() } }
}

function messageComposer(opening: boolean) {
  const field = multiline(draft, 4000, opening ? 3 : 2)
  field.required = true
  field.placeholder = opening ? 'Review the retained backup evidence for my registered lab VM.' :
    'Ask for progress, add a note, or change the objective'
  field.addEventListener('input', () => { draft = field.value })
  const form = el('form', 'mw-composer', labelControl('Mission message', field))
  const send = el('button', 'button primary', 'Send')
  send.type = 'submit'
  form.append(el('div', 'mw-actions', send))
  field.addEventListener('keydown', event => {
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing) return
    event.preventDefault()
    form.requestSubmit()
  })
  form.addEventListener('submit', async event => {
    event.preventDefault()
    const value = field.value.trim()
    if (!value) return
    if (opening) await openConversation(value)
    else if (await mutate('conversation_message', { text: value })) {
      panel.querySelector<HTMLTextAreaElement>('.mw-composer textarea')?.focus({ preventScroll: true })
    }
  })
  return form
}

async function mutate(type: string, data: Json = {}, target: HTMLElement = notice, expected = snapshot?.revision) {
  return submitChange(path(), { type, ...data }, target, expected)
}
async function submitChange(endpoint: string, data: Json, target: HTMLElement, expected: unknown) {
  if (actionPending || refreshPending || typeof expected !== 'number') return false
  const { signal } = missionScope
  const isConversation = endpoint === path() && data.type === 'conversation_message'
  const signature = JSON.stringify(isConversation ? data : [endpoint, expected, data])
  const previous = isConversation ? conversationRetry : retry
  const id = previous?.signature === signature ? previous.id : crypto.randomUUID()
  // A background snapshot can advance before the browser receives the mutation receipt.
  const expectedRevision = isConversation && conversationRetry?.signature === signature
    ? conversationRetry.expected : expected
  if (isConversation) conversationRetry = { signature, id, expected: expectedRevision }
  retry = isConversation ? null : { signature, id }
  actionPending = true
  target.hidden = true
  target.textContent = ''
  renderHeader()
  let accepted = false
  try {
    const result = await request(endpoint, { signal, method: 'POST',
      data: { expected_revision: expectedRevision, request_id: id, ...data }, timeoutMs: endpoint.endsWith('/analysis') ? 90000 : 12000 })
    if (!result) throw new Error('The API did not confirm this change.')
    accepted = true
    const record = await fetchSnapshot(signal)
    if (signal.aborted) return false
    snapshot = record
    if (target === editorNotice && editor.open) editor.close()
    retry = null
    if (isConversation) conversationRetry = null
    if (data.type === 'discussion_added' || (data.type === 'conversation_message' && draft.trim() === data.text)) draft = ''
    render()
    const change = object(result.data)
    message(data.type === 'objective_check_requested' ? 'Evidence check queued.' :
      data.type === 'archive_integrity_requested' ? change?.check ? 'Archive integrity check queued.' :
        object(change?.objective)?.status === 'verified' ? 'Archive integrity verified.' : 'Archive integrity check recorded.' :
      data.type === 'conversation_review_started' ? 'Review started.' :
      data.type === 'analysis_objective_adopted' ? 'Objective and review plan updated.' :
      data.type === 'context_updated' && change?.plan_id ? 'Brief and review plan updated.' :
      data.type === 'conversation_message' ? '' : 'Mission updated.')
    return true
  } catch (error) {
    if (!signal.aborted) {
      if (!accepted && isConversation && error instanceof ApiError &&
          error.status >= 400 && error.status < 500 && error.status !== 408 && error.status !== 429) conversationRetry = null
      showError(error, target)
      if (accepted) target.textContent = 'The change was accepted. Refresh to confirm the current mission.'
    }
    return false
  } finally {
    if (!signal.aborted) { actionPending = false; renderHeader() }
  }
}
function cancelMission() {
  const expected = snapshot?.revision
  dialog('Cancel mission', form('Confirm cancellation', [
    el('p', 'muted', 'The mission and its saved records will remain available for inspection.'),
  ], () => mutate('mission_cancelled', {}, editorNotice, expected)))
}

function completeMission() {
  const expected = snapshot?.revision
  dialog('Complete mission', form('Confirm completion', [
    el('p', 'muted', 'ARIA will recheck the current objectives and retained evidence before recording completion.'),
  ], () => mutate('mission_completed', {}, editorNotice, expected)))
}

function currentAnalyses() {
  const byRole = object(snapshot?.analyses)
  const last = object(snapshot?.last_analysis)
  if (!byRole) return last ? [last] : []
  return rows(Object.values(byRole)).sort((a, b) => (number(b.revision) ?? 0) - (number(a.revision) ?? 0))
}

function analysisCard(analysis: Json, canReview: boolean) {
  const extraction = object(analysis.extraction)
  const isPassage = Boolean(object(analysis.passage))
  const title = human(analysis.role) + (isPassage ? ' passage analysis' : ' analysis')
  const article = el('article', 'mw-note mw-analysis', el('header', '', el('strong', '', title), el('span', '', text(analysis.model_id))),
    el('p', 'subtle', 'Model interpretation · Unconfirmed'),
    analysis.summary ? el('p', 'mw-prewrap', text(analysis.summary)) : null, listFacts(analysis, [['uncertainties', 'Uncertainties']]),
    extraction ? listFacts({ ...extraction, clarifications: strings(extraction.clarifications).map(item => human(item)) }, [
      ['objectives', 'Stated objectives'], ['stated_facts', isPassage ? 'Statements in the passage' : 'Statements in the description'],
      ['uncertainties', 'Stated uncertainties'],
      ['environment', 'Environment'], ['claimed_scope', 'Claimed scope'], ['restrictions', 'Restrictions'],
      ['resources', 'Resources'], ['success_criteria', 'Stated success criteria'], ['clarifications', 'Needs clarification'],
    ]) : null,
    ...rows(analysis.hypotheses).map(item => el('p', 'subtle', 'Hypothesis · ' + text(item.text))),
    canReview && extraction && !isPassage && analysis.request_id ? button('Review suggested context',
      () => void openSourceAnalysis(text(analysis.role), text(analysis.request_id), 'description')) : null,
    rows(analysis.proposed_reviews).length ? button('Open review decisions', () => go('reviews')) : null)
  article.setAttribute('aria-label', title)
  return article
}

function reviewOutcome(goals: Json[], verified: number) {
  const current = snapshot?.completion_state === 'verified'
  const proof = object(snapshot?.completion)
  const integrityOnly = goals.some(goal => rows(goal.criteria).some(criterion => criterion.check === 'retained_har_integrity'))
  const outcome = el('section', 'mw-context',
    el('div', 'mw-row-head', el('h3', '', 'Review outcome'), el('span', 'subtle', verified + ' of ' + goals.length + ' verified')),
    !current ? el('p', '', 'The recorded completion needs review against the current evidence.') : null,
    proof?.revision != null ? el('p', 'subtle', 'Completion recorded at revision ' + String(proof.revision)) : null,
    integrityOnly ? el('p', 'subtle', 'The archive integrity check covers the saved capture. Captured behavior remains a retained observation.') : null,
    ...goals.map(goal => el('article', 'mw-record',
      el('header', 'mw-row-head', el('h4', '', text(goal.title)), badge(goal.status)), ...objectiveCriteria(goal))),
    el('div', 'mw-actions', button('Inspect evidence', () => go('evidence')), button('Review decisions', () => go('reviews'))))
  outcome.setAttribute('aria-label', 'Review outcome')
  return outcome
}

function guidedConversation() {
  const intake = object(snapshot?.intake)!
  const context = object(snapshot?.context)
  const reference = object(intake.reference)
  const defaults = object(intake.defaults)
  const configuration = object(snapshot?.configuration)
  const state = text(snapshot?.status)
  const editable = ['draft', 'active'].includes(state)
  const needsConfirmation = state === 'draft' && intake.confirmed_revision === null
  const needsAsset = needsConfirmation && !['ready', 'evidence_only'].includes(text(intake.state))
  const stale = intake.reference_current === false
  const goals = rows(snapshot?.objectives)
  const primary = goals.find(item => item.id === 'conversation-objective')
  const objectiveSource = object(primary?.analysis_source)
  const briefAnalyses = currentAnalyses().filter(item => item.request_id &&
    item.context_revision === context?.revision && object(item.extraction))
  const suggestion = briefAnalyses.find(item => strings(object(item.extraction)?.objectives).length)
  const briefAnalysis = suggestion ?? briefAnalyses[0]
  const extraction = object(briefAnalysis?.extraction)
  const missing = new Set(strings(extraction?.clarifications))
  if (extraction && !strings(extraction.objectives).length) missing.add('objective')
  if (extraction && !strings(extraction.success_criteria).length) missing.add('success_criteria')
  const questions = [
    ['objective', 'What specific question should this review answer?'],
    ['success_criteria', 'What evidence would show the review is complete?'],
    ['scope', 'Which retained records should this review cover?'],
    ['restrictions', 'What limits should apply to this review?'],
    ['intent', 'What do you want to learn from this review?'],
  ].filter(([code]) => missing.has(code)).map(([, question]) => question)
  const analysisRequest = object(snapshot?.analysis_request)
  const analysisStatus = text(analysisRequest?.status)
  const waitingForAnalysis = ['pending', 'unknown'].includes(analysisStatus)
  const modelStatusMessage = analysisStatus === 'pending' ? 'A model request is pending.'
    : analysisStatus === 'unknown' ? 'The provider result is unknown. Check model accounting before retrying.'
      : text(analysisRequest?.message, 'The model request failed. Check the mission’s model and spending status.')
  const analysisAction = state === 'active' && (briefAnalysis
    ? button(suggestion ? 'Review objective suggestions' : 'Review brief analysis', () => void openSourceAnalysis(
      text(briefAnalysis.role), text(briefAnalysis.request_id), 'description'))
    : configuration && !waitingForAnalysis ? button('Analyze brief with OpenRouter', () => openAnalysis(undefined, true)) : null)
  const reviewPlan = object(snapshot?.review_plan)
  const previousCompletion = snapshot?.completion_state === 'reopened' ? object(snapshot.completion) : null
  const tasks = rows(reviewPlan?.tasks)
  const checks = rows(Object.values(object(snapshot?.objective_checks) ?? {}))
  const pending = checks.some(check => check.status === 'queued')
  const failed = checks.some(check => check.status === 'failed')
  const archiveProblem = goals.find(goal => rows(goal.criteria).some(item => item.provenance === 'operator_selected_evidence') &&
    ['blocked', 'contradicted'].includes(text(goal.status)))
  const evidence = rows(snapshot?.recent_evidence)
  const profileId = configuration?.profile ?? defaults?.profile
  const profile = profiles.find(([id]) => id === profileId)?.[1] ?? 'General assistance'
  const replies: Record<string, string> = {
    objective_revised: 'I saved the revised objective and updated the review plan.',
    objective_unchanged: 'That objective is already current.',
    reference_resolved: 'I found that asset in your saved scope records.',
    reference_unchanged: 'That saved asset is already selected.',
    evidence_only: 'The review will use the evidence you provide.',
    note_saved: 'I saved your note in this review.',
  }
  const transcript = rows(snapshot?.discussion).flatMap(entry => {
    const reply = text(entry.reply_text, replies[text(entry.reply)] ?? '')
    return [el('article', 'mw-note mw-user-message',
      el('header', '', el('strong', '', 'You'), el('time', '', date(entry.timestamp))), el('p', '', text(entry.text))),
    ...(reply ? [el('article', 'mw-note mw-assistant-message', el('strong', '', 'ARIA'), el('p', '', reply))] : [])]
  })
  const progress = el('progress')
  const verified = goals.filter(goal => goal.status === 'verified').length
  progress.max = Math.max(1, goals.length)
  progress.value = verified
  progress.setAttribute('aria-label', 'Verified objectives')
  const check = button('Check evidence', () => void mutate(
    snapshot?.objective_check_queue_enabled === true ? 'objective_check_requested' : 'objective_checked',
    { objective_id: primary?.id },
  ))
  check.disabled = !primary || pending
  const provenance = el('details', 'mw-details',
    el('summary', '', 'Context and provenance'),
    fields([
      ['Objective source', 'Your message or edits'],
      ['Brief revision', String(context?.revision)],
      ['Asset selection revision', String(intake.revision)],
      ['Profile source', configuration ? 'Saved mission configuration' : human(defaults?.profile_source)],
      ...(reference ? [['Saved scope revision', String(reference.profile_revision)] as [string, string]] : []),
      ['OpenRouter model', text(configuration?.model_id ?? defaults?.model_id, 'Select in Mission settings')],
      ['Review spending ceiling', money(configuration?.budget_microusd ?? defaults?.budget_microusd)],
    ]),
    editable ? button('Edit saved context', () => editContext()) : null,
    intake.worker_state === 'not_configured' ? el('p', 'subtle', workerRecovery('not_configured')) : null,
    button('Worker status', () => go('worker')),
  )
  const options = rows(intake.candidates)
  const resolution = needsAsset || (needsConfirmation && stale) ? el('div', 'mw-review-prompt',
    el('p', '', stale ? 'The saved scope changed. Choose the asset again from the current records.' :
      intake.state === 'profile_conflict' ? 'The requested profile differs from the saved profile. Which saved asset should this review use?' :
      intake.state === 'ambiguous' ? 'Which saved asset should this review use?' :
      'I couldn’t match a current saved asset. What name or address is in its scope record?'),
    el('div', 'mw-actions', ...options.map(item => button(
      text(item.label) === text(item.asset) ? text(item.asset) : text(item.label) + ' · ' + text(item.asset),
      () => void mutate('conversation_message', { text: item.reply }),
    )), button('Review evidence only', () => void mutate('conversation_message', { text: 'Review evidence only' }))),
  ) : null
  const summary = el('section', 'mw-context mw-review-summary',
    el('div', 'mw-row-head', el('h3', '', 'Mission summary'),
      editable && primary ? button('Edit objective', () => editObjective(primary)) : null),
    el('p', 'mw-summary-objective', text(primary?.title)),
    el('div', 'mw-summary-scope', badge('recorded', profile),
      reference ? el('span', 'subtle', text(reference.label) + ' · Saved scope reference') : null),
    analysisAction || objectiveSource ? el('div', 'mw-actions', analysisAction,
      objectiveSource ? button('Inspect objective source', () => void openSourceAnalysis(
        text(objectiveSource.role), text(objectiveSource.request_id), 'description')) : null) : null,
    state === 'active' && questions.length ? el('div', 'mw-review-prompt',
      el('p', '', 'The brief analysis identified these open questions.'),
      el('ul', '', ...questions.map(question => el('li', '', question))),
      el('div', 'mw-actions', button('Update brief', () => editContext()))) : null,
    (waitingForAnalysis || analysisStatus === 'failed') && ['active', 'paused'].includes(state)
      ? el('div', 'mw-review-prompt', el('p', 'subtle', modelStatusMessage),
        el('div', 'mw-actions', button('Review model accounting', () => go('settings')),
          waitingForAnalysis ? button('Reconcile model request', () => void mutate('analysis_reconciled', {
            analysis_request_id: analysisRequest?.id,
          })) : null)) : null,
    stale && !needsConfirmation ? el('p', 'subtle', 'The saved scope reference changed. Inspect the retained sources before reporting.') : null,
    resolution,
    needsConfirmation && !needsAsset && !stale ? el('div', 'mw-review-prompt',
      el('p', '', 'Confirm the objective to start checking retained evidence.'),
      el('div', 'mw-actions', button('Confirm and start review', () => void mutate('conversation_review_started'), 'button primary'),
        button('Mission settings', () => go('settings'))),
    ) : null,
    provenance,
  )
  const progressSection = !needsConfirmation ? el('section', 'mw-context',
    el('div', 'mw-row-head', el('h3', '', 'Review progress'), el('span', 'subtle', verified + ' of ' + goals.length + ' verified')),
    progress,
    previousCompletion ? el('p', 'subtle', 'Review reopened. Previous completion was recorded at revision ' +
      String(previousCompletion.revision) + '.') : null,
    pending ? el('p', 'subtle', 'Evidence check queued. The result will appear here.') : null,
    failed ? el('p', 'subtle', 'An evidence check failed. Check the retained source and try again.') : null,
    archiveProblem ? el('p', 'subtle', archiveProblem.status === 'contradicted'
      ? 'An archive integrity check found changed metadata. Inspect the evidence and retrieve a fresh copy of the original capture.'
      : 'An archive integrity check could not confirm the saved source. Open Objectives to see the affected evidence.') : null,
    reviewPlan?.status === 'superseded' ? el('p', 'subtle', 'The review inputs changed. Open Review decisions to see the replacement plan or prepare it now.') : null,
    tasks.length ? el('ul', 'mw-review-steps', ...tasks.slice(0, 3).map(task =>
      el('li', '', el('span', '', text(task.purpose)), badge(task.completion_status),
        task.status !== 'awaiting_review' ? badge(task.status) : null))) : null,
    evidence.length ? el('div', 'mw-evidence-preview', el('h4', '', 'Recent evidence'),
      ...evidence.slice(0, 2).map(item => el('p', '',
        item.source === 'sanitized_har_import' ? 'Retained HTTP archive' : 'Saved observation', ' ',
        badge(item.trust, 'Observation')))) : null,
    el('div', 'mw-actions', state === 'active' ? check : null,
      state === 'active' ? button('HTTP archives', openArchives) : null,
      button('Inspect evidence', () => go('evidence')), button('Review decisions', () => go('reviews'))),
  ) : null
  return el('div', 'mw-conversation',
    summary, state === 'completed' ? reviewOutcome(goals, verified) : progressSection,
    el('section', 'mw-thread', ...transcript),
    editable ? messageComposer(false) : null,
    el('details', 'mw-details', el('summary', '', 'Sources and analysis'),
      documentsSection(editable, strings(context?.document_references)), ...conversationAnalyses(context, editable, state)),
  )
}

function conversation() {
  const context = object(snapshot?.context)
  const state = text(snapshot?.status)
  const editable = ['draft', 'active'].includes(state)
  const note = multiline(draft, 4000, 3)
  note.required = true
  note.placeholder = 'Add a question, observation, or follow-up'
  note.addEventListener('input', () => { draft = note.value })
  const articles = rows(snapshot?.discussion).map(entry => el('article', 'mw-note',
    el('header', '', el('strong', '', 'You'), el('time', '', date(entry.timestamp))), el('p', '', text(entry.text))))
  return el('div', 'mw-conversation',
    el('section', 'mw-context',
      el('header', 'mw-row-head', el('div', '', el('h3', '', 'Mission context'), context
        ? el('p', 'subtle', 'Operator statement · ' + (context.language === 'fr' ? 'French' : 'English')) : null),
      editable ? button(context ? 'Edit context' : 'Describe the situation', () => editContext()) : null),
      context ? el('p', 'mw-prewrap', text(context.description)) : empty('Start with the situation you want to understand.'),
      context?.intended_use ? fields([['Intended use', text(context.intended_use)]]) : null,
      context ? listFacts(context, [['known_facts', 'Declared facts'], ['unknowns', 'Open questions'],
        ['restrictions', 'Restrictions'], ['success_criteria', 'Success criteria'], ['evidence_references', 'Evidence references']]) : null,
      ...rows(context?.document_passages).flatMap(item => {
        const passage = passageReference(item)
        return passage ? [button(documentName(passage.document_id) + ' · ' + passageLocation(passage),
          () => void openCitedPassage(passage), 'button mw-citation')] : []
      }),
    ),
    documentsSection(editable, strings(context?.document_references)),
    ...conversationAnalyses(context, editable, state),
    el('section', 'mw-discussion', el('h3', '', 'Discussion'), ...articles,
      articles.length ? null : empty('No follow-up notes yet.')),
    editable ? form('Save note', [labelControl('Mission note', note)], () => mutate('discussion_added', { text: note.value.trim() })) : null)
}

function conversationAnalyses(context: Json | null, editable: boolean, state: string) {
  const analysisRequest = object(snapshot?.analysis_request)
  const needsReconciliation = ['pending', 'unknown'].includes(text(analysisRequest?.status))
  return [
    ...currentAnalyses().map(analysis => analysisCard(analysis, editable && Boolean(context))),
    ...rows(Object.values(object(snapshot?.passage_analyses) ?? {})).flatMap(analysis => {
      const passage = passageReference(object(analysis.passage) ?? {})
      return passage ? [el('article', 'mw-note', el('h3', '', human(analysis.role) + ' passage analysis'),
        el('p', 'subtle', documentName(passage.document_id) + ' · ' + passageLocation(passage)),
        button('Inspect passage analysis', () => void openSourceAnalysis(text(analysis.role), text(analysis.request_id))))] : []
    }),
    analysisRequest ? el('div', 'mw-actions', el('p', 'subtle', 'Model request · ' + human(analysisRequest.status)),
      analysisRequest.code ? el('p', 'subtle', human(analysisRequest.code)) : null,
      needsReconciliation && (!snapshot?.intake || !['active', 'paused'].includes(state))
        ? button('Reconcile model request', () => void mutate('analysis_reconciled', {
        analysis_request_id: analysisRequest.id,
      })) : null) : null,
    state === 'active' && context && !needsReconciliation && object(snapshot?.configuration) && (!snapshot?.intake || density > 0)
      ? button('Request OpenRouter analysis', () => openAnalysis()) : null,
  ]
}

function listFacts(record: Json, definitions: [string, string][]) {
  return el('div', 'mw-fact-grid', ...definitions.flatMap(([key, label]) => {
    const entries = strings(record[key])
    return entries.length ? [el('section', '', el('h4', '', label), el('ul', '', ...entries.map(entry => el('li', '', entry))))] : []
  }))
}

function documentsSection(editable: boolean, cited: string[]) {
  const documents = rows(snapshot?.documents)
  if (!documents.length && !editable) return null
  return el('section', 'mw-context', el('header', 'mw-row-head',
    el('div', '', el('h3', '', 'Source documents'), el('p', 'subtle', 'Retained locally as unconfirmed source material.')),
    editable ? button('Attach document', attachDocument) : null),
  ...documents.map(item => el('div', 'mw-row-head', el('div', '', el('strong', '', text(item.name)),
    el('p', 'subtle', human(item.language === 'fr' ? 'French' : 'English') +
      (cited.includes(text(item.id)) ? ' · Cited in context' : ''))),
  button('Inspect document', () => void openDocument(text(item.id), text(item.name))))))
}

function attachDocument() {
  const expected = snapshot?.revision
  const { signal } = missionScope
  const endpoint = path('/documents')
  const fileInput = input('file')
  fileInput.accept = '.txt,.md'
  fileInput.required = true
  const language = select([['en', 'English'], ['fr', 'French']], text(object(snapshot?.context)?.language, 'en'), () => {})
  dialog('Attach document', form('Save document', [
    el('p', 'subtle', 'Choose a UTF-8 .txt or .md file up to 32 KiB.'),
    labelControl('Document file', fileInput), labelControl('Document language', language),
  ], async () => {
    const file = fileInput.files?.[0]
    if (!file || file.size === 0 || file.size > 32 * 1024) {
      showError(new Error('Choose a non-empty file up to 32 KiB.'), editorNotice)
      return false
    }
    let content: string
    try {
      content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer())
    } catch {
      showError(new Error('Choose a UTF-8 text file.'), editorNotice)
      return false
    }
    if (signal.aborted || !editor.open) return false
    return submitChange(endpoint, { name: file.name, language: language.value, text: content }, editorNotice, expected)
  }))
}

function openArchives() {
  const expected = snapshot?.revision
  const { signal } = missionScope
  const endpoint = '/api/mission/' + encodeURIComponent(sid) + '/traffic'
  const fileInput = input('file')
  fileInput.accept = '.har,application/har+json'
  fileInput.required = true
  const acknowledgement = el('p', 'subtle')
  acknowledgement.setAttribute('role', 'status')
  acknowledgement.hidden = true
  const status = el('p', 'subtle')
  status.setAttribute('role', 'status')
  status.hidden = true
  const records = el('div', 'mw-records')
  const pagination = el('div', 'mw-actions')
  let cursor = ''
  let captures: Json[] = []
  let busy = false
  const refresh = button('Load captures', () => void loadCaptures())
  const next = button('Load earlier captures', () => void loadCaptures(cursor))
  const contents = el('section', 'mw-form', form('Import HTTP archive', [
    el('p', 'subtle', 'Choose a HAR file up to 1 MiB. The review uses sanitized metadata.'),
    labelControl('HAR file', fileInput),
  ], async () => {
    const file = fileInput.files?.[0]
    if (busy || !file) return false
    if (!file.size || file.size > 1024 * 1024) {
      showError(new Error('Choose a non-empty HAR file up to 1 MiB.'), editorNotice)
      return false
    }
    setBusy(true)
    editorNotice.hidden = true
    setLiveText(acknowledgement)
    setLiveText(status, 'Importing archive…')
    try {
      try {
        const result = await request(endpoint + '/import-har', { signal, method: 'POST', archive: file })
        if (!isOpen()) return false
        if (!result) throw new Error('The API did not confirm the archive import.')
        fileInput.value = ''
        setLiveText(acknowledgement,
          `${count(result.imported)} imported, ${count(result.duplicates)} already saved, ${count(result.skipped)} skipped.`)
      } catch (error) {
        if (isOpen()) { setLiveText(status); showError(error, editorNotice) }
        return false
      }
      return await fetchCaptures('')
    } finally { setBusy(false) }
  }), acknowledgement, status, records, pagination)

  function isOpen() { return !signal.aborted && contents.isConnected && editor.open }
  function setLiveText(node: HTMLElement, value = '') {
    node.textContent = value
    node.hidden = !value
  }
  function setBusy(value: boolean) {
    busy = value
    next.disabled = refresh.disabled = value
    for (const item of records.querySelectorAll('button')) item.disabled = value
  }
  async function readCaptures(before: string) {
    const query = new URLSearchParams({ limit: '12' })
    if (before) query.set('before', before)
    const result = await request(endpoint + '?' + query, { signal })
    if (!isOpen()) return false
    if (!result) throw new Error('Unable to read saved HTTP archives.')
    const page = rows(result.captures).filter(item => item.source === 'sanitized_har_import' && text(item.id))
    captures = before ? [...captures, ...page] : page
    cursor = text(result.next_before)
    const cards = captures.map(item => el('article', 'mw-record mw-row-head',
      el('div', '', el('strong', '', `${text(item.method, 'HTTP')} · ${count(item.response_status, 'Status unavailable')}`),
        el('p', 'subtle', text(item.destination, 'Destination unavailable')),
        el('p', 'subtle', date(item.captured_at ?? item.imported_at) + ' · ' + text(item.id).slice(0, 8))),
      button('Check archive integrity', async () => {
        if (busy || actionPending) return
        setBusy(true)
        try { await mutate('archive_integrity_requested', { capture_id: item.id }, editorNotice, expected) }
        finally { setBusy(false) }
      })))
    records.replaceChildren(...(cards.length ? cards : [empty('No saved HTTP archive captures on this page.')]))
    pagination.replaceChildren(...(cursor ? [next] : []))
    setLiveText(status)
    return true
  }
  async function fetchCaptures(before: string) {
    editorNotice.hidden = true
    setLiveText(status, 'Loading captures…')
    try { return await readCaptures(before) }
    catch (error) {
      if (isOpen()) {
        setLiveText(status)
        pagination.replaceChildren(refresh, ...(cursor ? [next] : []))
        showError(error, editorNotice)
      }
      return false
    }
  }
  async function loadCaptures(before = '') {
    if (busy) return
    setBusy(true)
    try { await fetchCaptures(before) }
    finally { setBusy(false) }
  }
  dialog('HTTP archives', contents)
  void loadCaptures()
}

type DocumentPassage = { document_id: string; line: number; column: number; sha256: string }

function passageReference(value: Json): DocumentPassage | null {
  const id = text(value.document_id)
  const line = number(value.line)
  const column = number(value.column)
  const digest = text(value.sha256)
  if (!id || line == null || !Number.isSafeInteger(line) || line < 1 || column == null ||
      !Number.isSafeInteger(column) || column < 1 || !/^[a-f0-9]{64}$/.test(digest)) return null
  return { document_id: id, line, column, sha256: digest }
}

function passageLocation(passage: DocumentPassage) {
  return `Redacted line ${passage.line}, column ${passage.column}`
}

function documentName(id: string) {
  return text(rows(snapshot?.documents).find(item => item.id === id)?.name, 'Source document')
}

async function openCitedPassage(reference: DocumentPassage) {
  const { signal } = missionScope
  const details = el('section', 'mw-record', empty('Loading cited passage…'))
  dialog(documentName(reference.document_id), details)
  const locator = '/passages/' + reference.line + '/' + reference.column + '?quote_sha256=' + reference.sha256
  try {
    const result = await request(path('/documents/' + encodeURIComponent(reference.document_id) + locator), { signal })
    if (signal.aborted || !details.isConnected) return
    const passage = object(result?.passage)
    if (passage?.sha256 !== reference.sha256 || typeof passage.text !== 'string') throw new Error('The saved passage could not be verified.')
    const excerpt = passage.text
    details.replaceChildren(el('p', 'subtle', passageLocation(reference)), el('div', 'mw-prewrap', excerpt))
    const cited = rows(object(snapshot?.context)?.document_passages)
    const pending = ['pending', 'unknown'].includes(text(object(snapshot?.analysis_request)?.status))
    if (snapshot?.status === 'active' && !pending && cited.some(item => item.document_id === reference.document_id &&
        item.line === reference.line && item.column === reference.column && item.sha256 === reference.sha256)) {
      details.append(button('Request passage analysis', () => {
        editor.close()
        openAnalysis({ reference, excerpt })
      }))
    }
  } catch (error) {
    if (!signal.aborted && details.isConnected) {
      details.replaceChildren()
      showError(error, editorNotice)
    }
  }
}

function analysisSource(source: Json, extraction: Json, isPassage: boolean) {
  const excerpt = text(source.text)
  const preview = el('p', 'mw-analysis-preview mw-prewrap')
  preview.setAttribute('aria-live', 'polite')
  const quotes = [...new Set([...strings(extraction.stated_facts), text(extraction.intent),
    ...['objectives', 'uncertainties', 'environment', 'claimed_scope', 'restrictions', 'resources', 'success_criteria']
      .flatMap(field => strings(extraction[field]))])].filter(quote => quote && excerpt.includes(quote))
  const highlight = (value: string) => {
    const parts = value ? excerpt.split(value) : [excerpt]
    preview.replaceChildren(...parts.flatMap((part, index) => index ? [el('mark', '', value), part] : [part]))
  }
  const quotePicker = select(quotes.map(quote => [quote, quote]), quotes[0] ?? '', highlight)
  highlight(quotes[0] ?? '')
  const localText = (value: unknown) => typeof value === 'string' && value.trim()
    ? el('div', 'mw-neighbor', el('small', 'subtle', 'Local surrounding text'), el('p', 'mw-prewrap', value)) : null
  return {
    section: el('section', 'mw-record', el('h3', '', isPassage ? 'Analyzed passage' : 'Analyzed mission description'),
      quotes.length ? labelControl('Highlight an extracted quote', quotePicker) : null,
      localText(source.before), preview, localText(source.after)),
    focusQuote: (quote: string) => {
      quotePicker.value = quote
      highlight(quote)
    },
  }
}

async function openSourceAnalysis(role: string, id: string, kind: 'description' | 'passages' = 'passages') {
  const { signal } = missionScope
  const expected = snapshot?.revision
  const isPassage = kind === 'passages'
  const details = el('section', 'mw-record', empty('Loading analysis source…'))
  dialog(human(role) + (isPassage ? ' passage analysis' : ' source review'), details)
  try {
    const record = await request(path('/analysis/' + kind + '/' + encodeURIComponent(role) + '/' + encodeURIComponent(id)), { signal })
    if (signal.aborted || !details.isConnected) return
    const source = object(record?.source)
    const extraction = object(record?.extraction)
    const historical = record?.historical === true
    if (!record || record.request_id !== id || !extraction || typeof source?.text !== 'string' ||
        (!historical && record.context_revision !== object(snapshot?.context)?.revision)) {
      throw new Error('The saved analysis source is unavailable. Refresh the mission and try again.')
    }
    const objectives = strings(extraction.objectives)
    const guided = !isPassage && !historical && snapshot?.status === 'active' && Boolean(snapshot.intake) && objectives.length > 0
    const sourceView = analysisSource(source, extraction, isPassage)
    details.replaceChildren(sourceView.section)
    if (!guided || density > 0) details.append(analysisCard(record, false))
    if (historical) details.prepend(el('p', 'subtle', 'Adopted from brief revision ' + String(record.context_revision)))
    if (guided) {
      const objective = select([['', 'Choose a quoted objective'], ...objectives.map((quote, index) =>
        [String(index), quote] as [string, string])], '', index => sourceView.focusQuote(index ? objectives[Number(index)] : ''))
      objective.required = true
      const criteria = strings(extraction.success_criteria).map(quote => ({ quote, control: input('checkbox') }))
      details.append(form('Apply to objective', [
        el('p', 'subtle', 'Review the quotes in context. Applying them updates the objective and prepares a new plan for review.'),
        labelControl('Suggested objective', objective),
        ...(criteria.length ? [el('fieldset', 'mw-form mw-dependencies', el('legend', '', 'Suggested criteria'),
          ...criteria.map(({ quote, control }) => labelControl(quote, control)))] : []),
      ], () => mutate('analysis_objective_adopted', {
        analysis_request_id: id, role, objective_index: Number(objective.value),
        criterion_indices: criteria.flatMap(({ control }, index) => control.checked ? [index] : []),
      }, editorNotice, expected)))
    }
    if (!isPassage && !historical && (!guided || density > 0) && ['draft', 'active'].includes(text(snapshot?.status))) {
      const choices = strings(extraction.stated_facts).map(quote => ({ quote, control: input('checkbox') }))
      if (choices.length) details.append(el('fieldset', 'mw-form', el('legend', '', 'Include as declared facts'),
        ...choices.map(({ quote, control }) => labelControl(quote, control))))
      details.append(button('Edit suggested context', () => {
        const stated_facts = choices.filter(({ control }) => control.checked).map(({ quote }) => quote)
        editor.close()
        editContext({ ...extraction, stated_facts })
      }))
    }
  } catch (error) {
    if (!signal.aborted && details.isConnected) {
      details.replaceChildren()
      showError(error, editorNotice)
    }
  }
}

function documentSearch(id: string, signal: AbortSignal) {
  const query = input('search', '', 160)
  query.required = true
  const results = el('section', 'mw-records')
  results.setAttribute('aria-live', 'polite')
  const endpoint = path('/documents/' + encodeURIComponent(id) + '/passages')
  return el('section', 'mw-records', form('Find passages', [labelControl('Search this document', query)], async () => {
    results.replaceChildren(empty('Searching retained text…'))
    try {
      const response = await request(endpoint, { signal, method: 'POST', data: { query: query.value.trim() } })
      if (signal.aborted || !results.isConnected) return false
      if (response?.document_id !== id || !Array.isArray(response.passages)) throw new Error('The API returned invalid passages.')
      const editable = ['draft', 'active'].includes(text(snapshot?.status))
      const matches = rows(response.passages).flatMap(item => {
        const reference = passageReference(item)
        if (!reference || reference.document_id !== id) return []
        return [el('article', 'mw-record', el('p', 'subtle', passageLocation(reference)),
          el('div', 'mw-prewrap', text(item.text)), editable ? button('Cite passage', () => {
            editor.close()
            editContext(undefined, reference)
          }) : null)]
      })
      results.replaceChildren(...(matches.length ? matches : [empty('No matching passages.')]))
      if (response.truncated === true) results.append(el('p', 'subtle', 'Showing the first eight matching passages.'))
      return true
    } catch (error) {
      if (!signal.aborted && results.isConnected) showError(error, results)
      return false
    }
  }), results)
}

async function openDocument(id: string, name: string) {
  const { signal } = missionScope
  const preview = el('section', 'mw-record', empty('Loading retained source…'))
  const contents = el('div', 'mw-records', documentSearch(id, signal), preview)
  dialog(name, contents)
  try {
    const record = await request(path('/documents/' + encodeURIComponent(id)), { signal })
    if (signal.aborted || !preview.isConnected) return
    if (object(record?.document)?.id !== id || typeof record?.preview !== 'string') {
      throw new Error('The API returned an invalid document.')
    }
    preview.replaceChildren(el('p', 'subtle', 'Redacted preview · Unconfirmed source'),
      el('div', 'mw-prewrap', record.preview))
    if (record.truncated === true) preview.append(el('p', 'subtle', 'Preview truncated.'))
  } catch (error) {
    if (!signal.aborted && preview.isConnected) {
      preview.replaceChildren()
      showError(error, editorNotice)
    }
  }
}

function editContext(suggestions?: Json, selectedPassage?: DocumentPassage) {
  const previous = object(snapshot?.context)
  const expected = snapshot?.revision
  const description = multiline(text(previous?.description), 4000, 5)
  description.required = true
  const language = select([['en', 'English'], ['fr', 'French']], text(previous?.language, 'en'), () => {})
  const intended = input('text', text(previous?.intended_use) || text(suggestions?.intent))
  const categories = [['known_facts', 'Declared facts'], ['unknowns', 'Open questions'], ['restrictions', 'Restrictions'],
    ['success_criteria', 'Success criteria'], ['evidence_references', 'Evidence IDs']] as const
  const extracted: Record<string, unknown> = {
    known_facts: suggestions?.stated_facts, unknowns: suggestions?.uncertainties,
    restrictions: suggestions?.restrictions, success_criteria: suggestions?.success_criteria,
  }
  const structuredFields = categories.map(([key, label]) => {
    const existing = strings(previous?.[key])
    const additions = strings(extracted[key]).filter(value => !existing.includes(value))
    return { key, label, control: multiline([...existing, ...additions.slice(0, Math.max(0, 12 - existing.length))].join('\n')) }
  })
  const additional = el('details', 'mw-details', el('summary', '', 'Structure the context'),
    labelControl('Intended use', intended),
    ...structuredFields.map(({ label, control }) => labelControl(label, control)))
  additional.open = Boolean(suggestions)
  const linked = strings(previous?.document_references)
  const sources = rows(snapshot?.documents).map(item => {
    const choice = input('checkbox')
    choice.checked = linked.includes(text(item.id)) || selectedPassage?.document_id === item.id
    return { id: text(item.id), choice, label: labelControl(text(item.name), choice) }
  })
  const retained = rows(previous?.document_passages).flatMap(value => {
    const reference = passageReference(value)
    if (reference && selectedPassage && reference.document_id === selectedPassage.document_id &&
        reference.line === selectedPassage.line && reference.column === selectedPassage.column) return []
    return reference ? [reference] : []
  })
  if (selectedPassage) retained.push(selectedPassage)
  const passages = retained.map(reference => {
    const choice = input('checkbox')
    choice.checked = true
    return { reference, choice, label: labelControl(documentName(reference.document_id) + ' · ' + passageLocation(reference), choice) }
  })
  dialog(suggestions ? 'Review suggested context' : 'Edit mission context', form('Save context', [
    labelControl('Situation description', description), labelControl('Description language', language), additional,
    ...(sources.length ? [el('fieldset', 'mw-form', el('legend', '', 'Cited source documents'), ...sources.map(item => item.label))] : []),
    ...(passages.length ? [el('fieldset', 'mw-form', el('legend', '', 'Cited passages'), ...passages.map(item => item.label))] : []),
  ], () => {
    const document_references = sources.filter(item => item.choice.checked).map(item => item.id)
    return mutate('context_updated', { context: {
      description: description.value.trim(), language: language.value, intended_use: intended.value.trim() || null,
      document_references,
      document_passages: passages.filter(item => item.choice.checked && document_references.includes(item.reference.document_id))
        .map(item => item.reference),
      ...Object.fromEntries(structuredFields.map(({ key, control }) => [key, values(control.value)])),
    } }, editorNotice, expected)
  }))
}

function objectiveCriteria(objective: Json) {
  const assessments = rows(objective.assessment)
  return rows(objective.criteria).map(criterion => {
    const assessment = assessments.find(result => result.id === criterion.id)
    const references = strings(criterion.evidence_references)
    return el('div', 'mw-criterion', el('p', '', text(criterion.statement)),
      el('small', '', human(criterion.check ?? 'human_review')),
      assessment ? el('p', 'subtle', (criterion.check === 'retained_har_integrity'
        ? 'Source integrity · ' : 'Criterion · ') + human(assessment.status)) : null,
      references.length ? el('p', 'mono', references.join(' · ')) : null)
  })
}

function objectives() {
  const goals = rows(snapshot?.objectives)
  const context = object(snapshot?.context)
  const suggestedCriteria = strings(context?.success_criteria)
  const state = text(snapshot?.status)
  const editable = ['draft', 'active'].includes(state)
  const blockers = strings(snapshot?.completion_blockers)
  const completion = object(snapshot?.completion)
  const checkQueue = snapshot?.objective_check_queue_enabled === true
  const checks = object(snapshot?.objective_checks)
  const explanations: Record<string, string> = {
    mission_context_missing: 'Save the mission context.',
    objectives_unverified: 'Verify every objective against retained evidence.',
    review_plan_unverified: 'Approve and verify the current review plan.',
    analysis_unresolved: 'Resolve the pending model request.',
    objective_check_pending: 'Wait for the queued evidence check to finish.',
  }
  const checkMessages: Record<string, string> = {
    queued: 'Evidence check queued',
    completed: 'Evidence check finished',
    failed: 'Evidence check could not finish. Check the review worker and try again.',
    cancelled: 'Evidence check cancelled',
    superseded: 'Mission inputs changed. Run a new evidence check.',
  }
  const titles = new Map(goals.map(item => [text(item.id), text(item.title)]))
  return el('div', 'mw-records',
    snapshot?.review_only === true && (state === 'completed' || (editable && goals.length)) ? el('section', 'mw-record',
      el('h3', '', state === 'completed' && !blockers.length ? 'Verified completion' : 'Completion requirements'),
      blockers.length ? el('ul', '', ...blockers.map(code => el('li', '', explanations[code] ?? human(code)))) : null,
      state === 'completed' && completion ? listFacts(completion, [['evidence_references', 'Retained evidence']]) : null) : null,
    el('div', 'mw-row-head', el('p', 'subtle', 'Criteria use saved evidence references and tracked dependencies.'),
      editable ? el('div', 'mw-actions', button('Add objective', () => editObjective(), 'button primary', 'plus'),
        suggestedCriteria.length ? button('Draft from mission criteria', () => editObjective(null, {
          title: text(context?.intended_use), criteria: suggestedCriteria.map(statement => ({ statement })),
        })) : null) : null),
    ...goals.map(item => {
      const checkStatus = text(object(checks?.[text(item.id)])?.status)
      return el('article', 'mw-record',
      el('header', 'mw-row-head', el('h3', '', text(item.title)), badge(item.status)),
      el('p', 'subtle', 'Revision ' + (number(item.revision) ?? 'unknown')),
      ...objectiveCriteria(item),
      strings(item.dependencies).length ? el('p', 'subtle', 'Requires ' + strings(item.dependencies).map(id => titles.get(id) ?? id).join(', ')) : null,
      checkMessages[checkStatus] ? el('p', 'subtle', checkMessages[checkStatus]) : null,
      editable ? el('div', 'mw-actions', button('Revise objective', () => editObjective(item)),
        checkStatus === 'queued' ? null : button('Check evidence', () => void mutate(
          checkQueue ? 'objective_check_requested' : 'objective_checked', { objective_id: item.id }))) : null)
    }),
    goals.length ? null : empty('No objectives saved.'))
}
function editObjective(previous: Json | null = null, draftObjective?: Json) {
  const expected = snapshot?.revision
  const title = input('text', text((previous ?? draftObjective)?.title))
  title.required = true
  const criteria = el('div', 'mw-form')
  const entries: { id: string; statement: HTMLInputElement; refs: HTMLTextAreaElement; check: HTMLSelectElement }[] = []
  const addCriterion = (record: Json = {}) => {
    const statement = input('text', text(record.statement))
    statement.required = true
    const refs = multiline(strings(record.evidence_references).join('\n'))
    const check = select([['human_review', 'Human review'], ['retained_har_integrity', 'Retained HAR integrity']],
      text(record.check, 'human_review'), () => {})
    const item = { id: text(record.id, crypto.randomUUID()), statement, refs, check }
    const row = el('div', 'mw-criterion',
      labelControl('Acceptance criterion', statement), labelControl('Verification method', check),
      labelControl('Evidence IDs', refs))
    row.append(button('Remove criterion', () => {
      if (entries.length <= 1) return
      entries.splice(entries.indexOf(item), 1)
      row.remove()
      add.disabled = false
    }))
    criteria.append(row)
    entries.push(item)
    add.disabled = entries.length >= 12
  }
  const add = button('Add criterion', () => addCriterion())
  const saved = rows((previous ?? draftObjective)?.criteria)
  for (const item of saved.length ? saved : [{}]) addCriterion(item)
  const selectedDependencies = new Set(strings(previous?.dependencies))
  const deps = rows(snapshot?.objectives).filter(item => item.id !== previous?.id).map(goal => {
    const checkbox = input('checkbox', text(goal.id))
    checkbox.checked = selectedDependencies.has(checkbox.value)
    return { checkbox, field: labelControl(text(goal.title), checkbox) }
  })
  const depsGroup = el('fieldset', 'mw-dependencies', el('legend', '', 'Requires these objectives'), ...deps.map(item => item.field))
  const id = text(previous?.id, crypto.randomUUID())
  dialog(previous ? 'Revise objective' : 'Add objective', form('Save objective', [
    labelControl('Objective title', title), criteria, add, ...(deps.length ? [depsGroup] : []),
  ], () => mutate('objective_revised', { objective: {
    id, title: title.value.trim(), dependencies: deps.filter(item => item.checkbox.checked).map(item => item.checkbox.value),
    criteria: entries.map(item => ({ id: item.id, statement: item.statement.value.trim(), check: item.check.value,
      evidence_references: values(item.refs.value) })),
  } }, editorNotice, expected)))
}

function configuration() {
  const settings = object(snapshot?.configuration)
  if (settings) return el('div', 'mw-records', fields([
    ['OpenRouter model', text(settings.model_id)], ['Mission spending ceiling', money(settings.budget_microusd)],
    ['Review profile', profiles.find(([id]) => id === settings.profile)?.[1] ?? human(settings.profile)],
  ]), modelBudget(settings), link('Inspect model accounting in Mission Control', '/dashboard?view=analytics&sid=' + encodeURIComponent(sid)))
  return el('div', 'mw-records',
    el('p', 'subtle', 'Choose a review profile and a model before requesting analysis. You can keep working with saved records without model access.'),
    ...(['draft', 'active'].includes(text(snapshot?.status)) ? [button('Configure mission', configure, 'button primary')] : []))
}

function modelBudget(settings: Json) {
  const { signal } = panelScope
  const endpoint = '/api/team/' + encodeURIComponent(sid)
  const model = text(settings.model_id)
  const content = el('section', 'mw-record', el('h3', '', 'Analysis budget'))
  const status = el('p', 'subtle')
  status.setAttribute('role', 'status')
  const details = el('div', 'mw-records')
  const verify = button('Verify OpenRouter pricing', () => void load(true))
  const mayApprove = ['draft', 'active'].includes(text(snapshot?.status))
  content.append(status, details)
  if (mayApprove) content.append(el('div', 'mw-actions', verify))

  async function load(refreshPrice = false) {
    verify.disabled = true
    details.replaceChildren()
    status.textContent = refreshPrice ? 'Verifying OpenRouter pricing…' : 'Loading saved budget…'
    try {
      if (refreshPrice) await request(endpoint + '/model-tariff/refresh', { signal, method: 'POST', timeoutMs: 35000 })
      const record = await request(endpoint + '/model-budget', { signal })
      if (signal.aborted) return
      const limits = object(record?.limits)
      const admission = object(record?.admission)
      const remaining = object(admission?.remaining)
      const selection = object(record?.configured_selection)
      const revision = text(record?.revision)
      if (!limits || !remaining || selection?.model !== model || selection?.provider !== 'openrouter' || !/^[a-f0-9]{64}$/.test(revision)) {
        throw new Error('The saved budget could not be matched to this mission model.')
      }
      const quote = object(object(record?.tariff_quotes)?.[model])
      const quoteId = text(quote?.id)
      const rate = number(quote?.microusd_per_million)
      const fresh = quote?.model === model && quote.provider === 'openrouter' && quoteId && rate && Date.parse(text(quote.expires_at)) > Date.now()
      const approved = Boolean(fresh && record?.approved_at && rows(limits.tariffs).some(item =>
        item.provider === 'openrouter' && item.model === model && item.quote_id === quoteId && item.microusd_per_million === rate))
      status.textContent = approved ? 'Pricing approved.' : fresh ? 'Pricing verified. Spending approval required.' : 'Verify current pricing to approve spending.'
      details.append(fields([['Available requests', count(remaining.calls)], ['Available tokens', count(remaining.tokens)],
        ['Available spending', money(remaining.cost_microusd)]]))
      const usage = object(record?.usage)
      if (density > 0 && usage && Object.keys(usage).length) details.append(fields([
        ['Reserved spending', money(usage.reserved_cost_microusd)],
        ['Reported spending', money(usage.reported_cost_microusd)],
        ['Requests with unconfirmed cost', count(usage.unknown_cost_calls)],
      ]))
      if (fresh) details.append(fields([['Input price per million tokens', '$' + text(quote.input_usd_per_million)],
        ['Output price per million tokens', '$' + text(quote.output_usd_per_million)],
        ['Pricing valid until', date(quote.expires_at)]]))
      const reasons = strings(admission?.reasons)
      if (reasons.length) details.append(el('p', 'subtle', reasons.map(reason => human(reason)).join(' · ')))
      if (mayApprove && fresh) details.append(button(approved ? 'Review spending limits' : 'Review spending approval', () => {
        editModelBudget(endpoint, model, settings, limits, revision, quoteId, rate, async () => {
          if (!signal.aborted) await load()
        })
      }))
    } catch (error) {
      if (!signal.aborted) showError(error, status)
    } finally {
      verify.disabled = false
    }
  }

  void load()
  return content
}

function editModelBudget(endpoint: string, model: string, settings: Json, limits: Json, revision: string,
                         quoteId: string, rate: number, saved: () => Promise<void>) {
  const { signal } = missionScope
  const cap = number(settings.budget_microusd) ?? 0
  const permittedCost = Math.min(cap, number(limits.max_cost_microusd) ?? 0)
  const maxCalls = input('number', String(number(limits.max_calls) ?? 0))
  const maxTokens = input('number', String(number(limits.max_tokens) ?? 0))
  const maxCost = input('number', String(permittedCost / 1000000))
  Object.assign(maxCalls, { min: '0', max: '10000', step: '1', required: true })
  Object.assign(maxTokens, { min: '0', max: '100000000', step: '1', required: true })
  Object.assign(maxCost, { min: '0', max: String(cap / 1000000), step: '0.000001', required: true })
  const editorForm = form('Approve analysis budget', [
    fields([['Selected OpenRouter model', model], ['Mission spending ceiling', money(cap)]]),
    labelControl('Maximum model requests', maxCalls), labelControl('Maximum model tokens', maxTokens),
    labelControl('Maximum approved spending in USD', maxCost),
  ], async () => {
    editorNotice.hidden = true
    try {
      const data = await request(endpoint + '/model-budget', { signal, method: 'PUT', data: {
        expected_revision: revision, max_calls: maxCalls.valueAsNumber, max_tokens: maxTokens.valueAsNumber,
        max_cost_microusd: Math.round(maxCost.valueAsNumber * 1000000),
        tariffs: [{ provider: 'openrouter', model, quote_id: quoteId, microusd_per_million: rate }],
      } })
      if (!data || signal.aborted) return false
      if (editorBody.contains(editorForm)) editor.close()
      await saved()
      if (!signal.aborted) message('Analysis budget approved.')
      return !signal.aborted
    } catch (error) {
      if (!signal.aborted && editorBody.contains(editorForm)) showError(error, editorNotice)
      return false
    }
  })
  dialog('Review analysis budget', editorForm)
}

function configure() {
  const expected = snapshot?.revision
  const defaults = object(object(snapshot?.intake)?.defaults)
  const profile = select(profiles, text(defaults?.profile, 'assistance'), () => {})
  const model = input('text', text(defaults?.model_id), 150)
  model.required = true
  model.placeholder = 'organization/model'
  model.pattern = '[A-Za-z0-9_.\\-]+/[A-Za-z0-9_.:\\-]+'
  const dollars = input('number', String((number(defaults?.budget_microusd) ?? 0) / 1e6))
  Object.assign(dollars, { min: '0', max: '100', step: '0.000001', required: true })
  const catalog = el('div', 'mw-catalog')
  const modelInfo = el('p', 'subtle')
  const browse = button('Browse OpenRouter models', async () => {
    browse.disabled = true
    const { signal } = missionScope
    catalog.replaceChildren(empty('Loading OpenRouter catalog…'))
    try {
      const response = await request(path('/models'), { signal })
      if (signal.aborted) return
      const candidates = rows(response?.models).filter(record => record.available === true && record.structured_outputs === true)
      if (response?.state !== 'available' || !candidates.length) {
        const detail = object(response?.detail)
        catalog.replaceChildren(empty(text(detail?.message, text(response?.detail, 'No structured-output models are available.'))))
        return
      }
      const picker = select([['', 'Choose a model'], ...candidates.map(record => [text(record.id), text(record.name, text(record.id))] as [string, string])], '', id => {
        const record = candidates.find(item => item.id === id)
        if (!record) return
        model.value = id
        const tokens = number(record.context_length)
        const prices = [record.input_usd_per_million, record.output_usd_per_million].map(value => text(value) ? '$' + text(value) : 'unknown')
        modelInfo.textContent = [tokens ? tokens.toLocaleString() + ' context tokens' : 'Context window unknown',
          prices.join(' input / ') + ' output per million tokens', strings(record.capabilities).join(', ')].filter(Boolean).join(' · ')
      })
      catalog.replaceChildren(labelControl('OpenRouter catalog', picker), modelInfo)
    } catch (error) { if (!signal.aborted) showError(error, catalog) }
    finally { browse.disabled = false }
  })
  dialog('Configure mission', form('Save configuration', [
    labelControl('Review profile', profile), labelControl('OpenRouter model ID', model), browse, catalog,
    labelControl('Mission limit in USD', dollars),
  ], () => mutate('configure', { configuration: { profile: profile.value, model_id: model.value.trim(),
    budget_microusd: Math.round(Number(dollars.value) * 1e6) } }, editorNotice, expected)))
}
function openAnalysis(selection?: { reference: DocumentPassage; excerpt: string }, guided = false) {
  const expected = snapshot?.revision
  const role = select(roles, 'planner', () => {})
  const agree = input('checkbox')
  agree.required = true
  const label = selection ? 'passage' : 'description'
  const excerpt = selection?.excerpt ?? text(object(snapshot?.context)?.description)
  dialog('Request OpenRouter analysis', form('Send ' + label + ' for analysis', [
    el('p', 'muted', 'Review the ' + label + ' below for confidential information before sharing it.'),
    el('p', 'mw-analysis-preview mw-prewrap', excerpt),
    ...(!guided ? [labelControl('Cognitive role', role)] : []),
    labelControl('Share this ' + label + ' with OpenRouter', agree),
  ], () => submitChange(path('/analysis'), selection ? {
    role: role.value, passage: selection.reference, share_passage: agree.checked,
  } : { role: role.value, share_description: agree.checked }, editorNotice, expected)))
}
function reviews() {
  const plan = object(snapshot?.review_plan)
  const reflection = object(plan?.reflection)
  const rebuild = object(snapshot?.review_rebuild)
  const reasoning = object(plan?.reasoning_context)
  const hypotheses = object(reasoning?.items)
  const conflicts = object(plan?.evidence_conflicts)
  const conflictEntries = Object.entries(object(conflicts?.items) ?? {})
  const planned = rows(plan?.tasks)
  const proposed = currentAnalyses().flatMap(analysis => rows(analysis.proposed_reviews))
  const mayDecide = ['draft', 'active'].includes(text(snapshot?.status))
  const goals = rows(snapshot?.objectives)
  const expanded = new Set(Array.from(panel.querySelectorAll<HTMLDetailsElement>('details[data-review-objective][open]'),
    detail => detail.dataset.reviewObjective))
  const goalNames = new Map(goals.map(goal => [goal.id, text(goal.title)]))
  const byId = new Map(planned.map(item => [item.id, item]))
  const queued = rebuild?.status === 'queued'
  const preparation = button(queued ? 'Prepare plan now' : 'Prepare review plan',
    () => void mutate('review_plan_prepared'), 'button primary')
  preparation.disabled = !goals.length || !object(snapshot?.context)
  const supersededMessage = queued ? 'Review inputs changed. A replacement plan is queued.'
    : rebuild?.status === 'failed' && rebuild?.plan_id === plan?.id
      ? 'The background revision did not finish. Prepare a new plan to continue.'
      : 'Review inputs changed. Prepare a new plan before recording decisions.'
  return el('div', 'mw-records',
    el('div', 'mw-row-head', el('div', '', el('h3', '', 'Review plan'),
      el('p', 'subtle', 'Review steps use saved mission records and require no model access.')),
    mayDecide && plan?.status !== 'current' ? preparation : null),
    plan?.status ? badge(plan.status) : null,
    plan?.status === 'superseded' ? el('p', 'subtle', supersededMessage) : null,
    reflection ? el('article', 'mw-record', el('h3', '', 'Plan revision'),
      rebuild?.status === 'completed' && rebuild?.new_plan_id === plan?.id
        ? el('p', '', rebuild.cause === 'evidence_integrity' ? 'Rebuilt after checking source integrity.'
          : rebuild.cause === 'planning_hypotheses' ? 'Rebuilt after the linked hypotheses changed.'
            : 'Rebuilt from the saved evidence.') : null,
      reflection.context_changed === true ? el('p', '', 'The mission context changed.') : null,
      listFacts({ objectives: strings(reflection.revised_objectives).map(id => goalNames.get(id) ?? id) },
        [['objectives', 'Updated objectives']]),
      ...rows(reflection.source_changes).map(change => el('p', '',
        text(change.evidence_reference) + ' · ' + human(change.previous_status) + ' → ' + human(change.current_status))),
      ...rows(reflection.conflict_changes).map(change => {
        const previous = object(change.previous)
        const current = object(change.current)
        const before = previous ? human(previous.disposition) : 'Outside the previous plan'
        const after = current ? human(current.disposition) : 'Outside this plan'
        return el('p', '', `Conflict ${text(change.id)} · ${before} → ${after}`)
      }),
      density === 2 ? el('p', 'subtle', 'Previous plan ' + text(reflection.previous_plan_id)) : null) : null,
    conflictEntries.length ? el('section', 'mw-record', el('h3', '', 'Open evidence conflicts'),
      el('p', 'subtle', 'Compare the saved observations and check what is still uncertain.'),
      ...conflictEntries.map(([id, value]) => {
        const conflict = object(value)
        return el('div', 'mw-criterion', el('p', '', `Conflict ${id} · ${human(conflict?.disposition)}`),
          listFacts(conflict ?? {}, [['evidence_references', 'Retained observations']]))
      }),
      conflicts?.truncated === true ? el('p', 'subtle', 'More open conflicts exist for the cited records.') : null) : null,
    reasoning?.truncated === true ? el('p', 'subtle', 'This plan includes a limited set of related hypotheses.') : null,
    ...[...planned, ...proposed].map(item => {
      const local = byId.has(item.id)
      const title = goalNames.get(item.objective_id) ?? text(item.purpose)
      const dependencies = strings(item.dependencies)
      const display = { ...item, dependencies: dependencies.map(id => goalNames.get(byId.get(id)?.objective_id) ?? id) }
      const related = strings(item.reasoning_references).flatMap(id => {
        const hypothesis = object(hypotheses?.[id])
        return hypothesis ? [hypothesis] : []
      })
      const reasoningDetails = related.length ? el('details', 'mw-details', el('summary', '', 'Related hypotheses'),
        ...related.map(hypothesis => el('div', 'mw-criterion',
          el('p', '', text(hypothesis.label)),
          el('small', 'subtle', 'Unconfirmed · Revision ' + text(String(hypothesis.revision))),
          listFacts(hypothesis, [['evidence_references', 'Linked evidence']])))) : null
      if (reasoningDetails) {
        const objectiveId = text(item.objective_id)
        reasoningDetails.dataset.reviewObjective = objectiveId
        reasoningDetails.open = expanded.has(objectiveId)
      }
      const contents = el('article', 'mw-record',
        el('header', 'mw-row-head', el('h3', '', title), badge(item.status)),
        local ? el('p', '', text(item.purpose)) : null,
        local ? el('p', 'subtle', 'Evidence status · ' + human(item.completion_status)) : null,
        listFacts(display, [['completion_criteria', 'Completion criteria'], ['dependencies', 'Depends on'],
          ['evidence_references', 'Evidence references']]),
        reasoningDetails,
        item.reason ? el('p', 'subtle', text(item.reason)) : null)
      contents.setAttribute('aria-label', title)
      if (mayDecide && item.status === 'awaiting_review' && (!local || plan?.status === 'current')) {
        const approve = button('Approve review', () => decide(item, 'approved'))
        approve.disabled = local && dependencies.some(id => byId.get(id)?.status !== 'approved')
        contents.append(el('div', 'mw-actions', approve,
          button('Reject review', () => decide(item, 'rejected')),
          button('Request revision', () => decide(item, 'revision_requested'))))
        if (approve.disabled) contents.append(el('p', 'subtle', 'Approve the prerequisite reviews first.'))
      }
      return contents
    }), planned.length || proposed.length ? null : empty(goals.length && object(snapshot?.context)
      ? 'No saved review plan.' : 'Save the mission context and an objective to prepare a review plan.'))
}
function decide(item: Json, decision: string) {
  const expected = snapshot?.revision
  const reason = multiline('', 500, 3)
  dialog(human(decision), form('Save decision', [
    el('p', '', text(item.purpose)), labelControl('Decision reason', reason),
  ], () => mutate('review_decided', { review_id: item.id, decision, reason: reason.value.trim() || null }, editorNotice, expected)))
}

async function graph(kind: Graph) {
  const { signal } = panelScope
  panel.replaceChildren(empty('Loading saved relationships…'))
  try {
    const data = await request(path('/graph/' + kind), { signal })
    if (signal.aborted) return
    if (data?.kind !== kind) throw new Error('The API returned an invalid graph.')
    const nodes = rows(data.nodes)
    const byId = new Map(nodes.map(node => [text(node.id), text(node.label)]))
    const edges = rows(data.edges)
    const list = el('div', 'mw-records',
      data.truncated === true ? el('p', 'subtle', 'Showing the first page of graph records.') : null,
      ...nodes.map(node => {
        const relations = edges.filter(edge => edge.source === node.id)
        const passage = passageReference(object(node.passage) ?? {})
        const label = node.kind === 'observation' && node.provenance === 'sanitized_har_import'
          ? 'Retained HAR capture' : text(node.label)
        const metadata: [string, string][] = [['Record ID', text(node.id)], ['Provenance', human(node.provenance)]]
        if (node.role) metadata.push(['Role', human(node.role)])
        if (node.model_id) metadata.push(['Model', text(node.model_id)])
        if (node.revision != null) metadata.push(['Revision', String(node.revision)])
        if (node.source_reference) metadata.push(['Source reference', text(node.source_reference)])
        if (node.source_integrity) metadata.push(['Source integrity', human(node.source_integrity)])
        if (node.observed_at) metadata.push(['Observed', date(node.observed_at)])
        const hashes = object(node.hashes)
        if (hashes) for (const [key, value] of Object.entries(hashes)) if (typeof value === 'string') metadata.push([human(key), value])
        return el('article', 'mw-record',
          el('header', 'mw-row-head', el('div', '', el('small', 'subtle', human(node.kind)), el('h3', '', label)), badge(node.state)),
          node.kind === 'document' ? button('Inspect document', () => void openDocument(text(node.source_reference), label)) : null,
          passage ? button('Inspect cited passage', () => void openCitedPassage(passage)) : null,
          node.kind === 'passage_analysis' ? button('Inspect passage analysis',
            () => void openSourceAnalysis(text(node.role), text(node.request_id))) : null,
          node.kind === 'adopted_analysis' ? button('Inspect analysis source',
            () => void openSourceAnalysis(text(node.role), text(node.request_id), 'description')) : null,
          el('details', 'mw-details', el('summary', '', 'Source and relationships'), fields(metadata),
            listFacts(node, [['evidence_references', 'Evidence references']]),
            ...relations.map(edge => el('div', '',
              el('p', '', human(edge.relation) + ' · ' + (byId.get(text(edge.target)) ?? text(edge.target))),
              listFacts(edge, [['evidence_references', 'Relationship evidence']])))))
      }),
      nodes.length ? null : empty('No saved records for this view.'))
    if (kind === 'evidence') list.prepend(link('Inspect retained captures in Mission Control',
      '/dashboard?view=traffic&sid=' + encodeURIComponent(sid)))
    panel.replaceChildren(list)
  } catch (error) { if (!signal.aborted) { panel.replaceChildren(empty('Saved relationships could not be loaded.')); showError(error) } }
}

async function events(after = 0, previous?: HTMLElement) {
  const { signal } = panelScope
  if (previous && eventLog?.records !== previous) return
  if (eventLog) eventLog.loading = true
  if (!previous) panel.replaceChildren(empty('Loading saved events…'))
  try {
    const data = await request(path('/events?after=' + after), { signal })
    if (signal.aborted) return
    if (!data || !Array.isArray(data.events)) throw new Error('The API returned an invalid event page.')
    const page = rows(data.events).map(item => el('article', 'mw-record',
      el('header', 'mw-row-head', el('h3', '', eventNames[text(item.type)] ?? human(item.type)), el('time', '', date(item.timestamp))),
      fields([['Sequence', String(item.sequence)], ['Revision', String(item.revision)], ['Origin', human(item.origin)],
        ['Event ID', text(item.id)], ['Correlation ID', text(item.correlation_id)]])))
    const records = previous ?? el('div', 'mw-records')
    records.querySelector('.mw-more')?.remove()
    if (page.length) records.querySelector('.mw-no-events')?.remove()
    records.append(...page)
    if (!previous && !page.length) {
      const placeholder = empty('No saved events.')
      placeholder.classList.add('mw-no-events')
      records.append(placeholder)
    }
    const cursor = number(data.cursor) ?? after
    const hasMore = data.has_more === true && cursor > after
    eventLog = { records, cursor, hasMore, loading: false }
    if (hasMore) {
      const next = cursor
      const more = button('Load more events', () => { more.disabled = true; void events(next, records) }, 'button mw-more')
      records.append(more)
    }
    if (!previous) panel.replaceChildren(records)
  } catch (error) {
    if (!signal.aborted) {
      if (eventLog) eventLog.loading = false
      if (!previous) panel.replaceChildren(empty('Saved events could not be loaded.'))
      const more = previous?.querySelector<HTMLButtonElement>('.mw-more')
      if (more) more.disabled = false
      showError(error)
    }
  }
}

async function boot() {
  if (!token()) return signIn()
  try {
    await loadMissions()
    missionsReady = true
    await choose(sid, 'replace')
  } catch (error) { showError(error); panel.replaceChildren(empty('The mission list could not be loaded. Reload to retry.')) }
}

render()
void boot()
