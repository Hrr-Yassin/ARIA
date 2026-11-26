// Derives the guided engagement path (scope → capture → evidence → review → report) from the
// authoritative reads Mission Control already holds. No DOM and no network: an unavailable read
// is reported as unknown, never as done or empty.

type Record_ = { [key: string]: unknown }
export type SourceRead = { state: string; value: Record_ | null }
export type GuideInput = { sid: string; session: SourceRead; traffic: SourceRead; team: SourceRead }

export type StepKey = 'scope' | 'capture' | 'evidence' | 'review' | 'report'
export type StepState = 'done' | 'ready' | 'waiting' | 'unknown'
export type GuideTarget =
  | { kind: 'view'; view: 'settings' | 'traffic' | 'investigation' | 'tasks' | 'workspace' }
  | { kind: 'capture'; id: string }
  | { kind: 'report'; id: string }
  | { kind: 'refresh' }
export type GuideAction = { label: string; target: GuideTarget }
export type GuideStep = { key: StepKey; label: string; state: StepState; note: string; action: GuideAction | null }
export type AwaitingItem = { kind: 'review' | 'conflict' | 'finding' | 'report'; id: string; title: string; note: string;
  state: string; target: GuideTarget }
export type RecentCapture = { id: string; title: string; note: string; importedAt: string }
export type Guide = { steps: GuideStep[]; next: GuideStep | null; awaiting: AwaitingItem[]; recent: RecentCapture[] }

const obj = (value: unknown): Record_ | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record_ : null
const str = (value: unknown, fallback = ''): string => typeof value === 'string' && value.trim() ? value : fallback
const list = (value: unknown): Record_[] => Array.isArray(value) ? value.map(obj).filter((item): item is Record_ => !!item) : []
const strs = (value: unknown): string[] => Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
const plural = (n: number, one: string, many = one + 's') => n + ' ' + (n === 1 ? one : many)

const readLabels: Record<string, string> = {
  loading: 'is loading', not_started: 'has not started', stale: 'is stale', unavailable: 'is unavailable', denied: 'was denied'
}
const unknownStep = (key: StepKey, label: string, source: string, read: SourceRead): GuideStep => ({
  key, label, state: 'unknown', note: source + ' ' + (readLabels[read.state] ?? 'is unavailable') + '.',
  action: read.state === 'loading' ? null : { label: 'Refresh ' + source.toLowerCase(), target: { kind: 'refresh' } }
})
const current = (read: SourceRead, sid: string) => {
  if (read.state !== 'available' || !read.value) return null
  const owner = str(read.value.session_id)
  return owner && owner !== sid ? null : read.value
}

/** States in which a saved-evidence review still needs work. */
const reviewOpen = new Set(['queued', 'running', 'awaiting_review', 'blocked'])
/** Verification states that wait on a recorded human decision. */
const findingDecision: Record<string, string> = {
  reproduced: 'Awaiting human review', reviewed: 'Awaiting reportability decision'
}

export function savedReviewTask(task: Record_, sid: string) {
  return task.session_id === sid && !task.campaign_id && (task.internal_review === 'analyze' || task.internal_review === 'challenge')
}

export function engagementGuide(input: GuideInput): Guide {
  const { sid } = input
  const session = current(input.session, sid)
  const traffic = current(input.traffic, sid)
  const team = input.team.state === 'available' ? input.team.value : null
  const steps: GuideStep[] = []
  const awaiting: AwaitingItem[] = []

  // 1. Scope: the engagement's recorded targets and exclusions.
  if (!session) steps.push(unknownStep('scope', 'Confirm scope', 'Session record', input.session))
  else {
    const scope = obj(session.scope)
    const targets = strs(scope?.targets).length ? strs(scope?.targets) : str(session.target) ? [str(session.target)] : []
    const exclusions = strs(scope?.exclusions)
    steps.push(targets.length ? { key: 'scope', label: 'Confirm scope', state: 'done',
      note: plural(targets.length, 'target') + ' · ' + plural(exclusions.length, 'exclusion'), action: null } :
      { key: 'scope', label: 'Confirm scope', state: 'ready', note: 'No approved target is recorded for this engagement.',
        action: { label: 'Record scope and profile in Settings', target: { kind: 'view', view: 'settings' } } })
  }

  // 2. Saved capture: retained HTTP traffic for this engagement.
  const captures = traffic ? list(traffic.captures).filter(row => str(row.id)) : []
  const recent = captures.slice(0, 3).map(row => ({ id: str(row.id),
    title: str(row.method, 'HTTP') + ' ' + str(row.destination, 'Unknown destination'),
    note: row.response_status !== undefined && row.response_status !== null ? 'HTTP ' + String(row.response_status) : 'No response status',
    importedAt: str(row.imported_at) }))
  if (!traffic) steps.push(unknownStep('capture', 'Import a saved capture', 'Traffic store', input.traffic))
  else steps.push(captures.length ? { key: 'capture', label: 'Import a saved capture', state: 'done',
    note: (traffic.next_before ? 'More than ' : '') + plural(captures.length, 'retained capture'), action: null } :
    { key: 'capture', label: 'Import a saved capture', state: 'ready', note: 'No HTTP capture is retained for this engagement.',
      action: { label: 'Import a sanitized HAR in Traffic', target: { kind: 'view', view: 'traffic' } } })

  // 3-5 read the durable team ledger.
  if (!team) {
    for (const [key, label] of [['evidence', 'Catalog evidence'], ['review', 'Review evidence'], ['report', 'Open the report draft']] as const) {
      steps.push(unknownStep(key, label, 'Team ledger', input.team))
    }
  } else {
    const evidence = list(team.evidence).filter(row => row.session_id === undefined || row.session_id === sid)
    const tasks = list(team.tasks).filter(task => savedReviewTask(task, sid))
    const conflicts = list(team.evidence_conflicts).filter(row => row.disposition === 'pending')
    const findings = list(team.verification_findings)
    const drafts = list(team.report_drafts)
    const signed = new Set(list(team.report_signoffs).map(row => str(row.report_id, str(row.id))))

    // 3. Evidence catalog.
    if (evidence.length) steps.push({ key: 'evidence', label: 'Catalog evidence', state: 'done',
      note: plural(evidence.length, 'catalogued record'), action: null })
    else if (recent.length) steps.push({ key: 'evidence', label: 'Catalog evidence', state: 'ready',
      note: 'Captures are retained but none is in the evidence catalog.',
      action: { label: 'Open the latest capture and add it to evidence', target: { kind: 'capture', id: recent[0].id } } })
    else steps.push({ key: 'evidence', label: 'Catalog evidence', state: traffic ? 'waiting' : 'unknown',
      note: traffic ? 'Waiting for a saved capture.' : 'Depends on the traffic store.', action: null })

    // 4. Saved-evidence review and conflicting observations.
    const queued = tasks.filter(task => task.state === 'queued')
    const active = tasks.filter(task => task.state !== 'queued' && reviewOpen.has(str(task.state)))
    const finished = tasks.filter(task => task.state === 'analyzed' || task.state === 'completed')
    for (const task of [...queued, ...active]) awaiting.push({ kind: 'review', id: str(task.id),
      title: str(task.objective, 'Saved-evidence review'), note: (task.internal_review === 'challenge' ? 'Challenge' : 'Analysis') +
        ' · ' + plural(strs(task.evidence_inputs).length, 'evidence record'), state: str(task.state, 'unknown'),
      target: { kind: 'view', view: 'tasks' } })
    for (const row of conflicts) awaiting.push({ kind: 'conflict', id: str(row.id), title: 'Conflicting observations',
      note: str(row.reason, 'Saved responses disagree'), state: 'pending', target: { kind: 'view', view: 'investigation' } })
    if (!evidence.length) steps.push({ key: 'review', label: 'Review evidence', state: 'waiting',
      note: 'Waiting for catalogued evidence.', action: null })
    else if (queued.length) steps.push({ key: 'review', label: 'Review evidence', state: 'ready',
      note: plural(queued.length, 'queued review') + ' ready to run.',
      action: { label: 'Run queued reviews in Tasks', target: { kind: 'view', view: 'tasks' } } })
    else if (conflicts.length) steps.push({ key: 'review', label: 'Review evidence', state: 'ready',
      note: plural(conflicts.length, 'conflict candidate') + ' need a disposition.',
      action: { label: 'Resolve conflicting observations', target: { kind: 'view', view: 'investigation' } } })
    else if (active.length) steps.push({ key: 'review', label: 'Review evidence', state: 'waiting',
      note: plural(active.length, 'review') + ' in progress or blocked.',
      action: { label: 'Inspect reviews in Tasks', target: { kind: 'view', view: 'tasks' } } })
    else if (finished.length) steps.push({ key: 'review', label: 'Review evidence', state: 'done',
      note: plural(finished.length, 'completed review'), action: null })
    else steps.push({ key: 'review', label: 'Review evidence', state: 'ready', note: 'No saved-evidence review is recorded.',
      action: { label: 'Queue a review from an evidence record', target: { kind: 'view', view: 'investigation' } } })

    // 5. Report draft and human sign-off.
    for (const row of findings) {
      const note = findingDecision[str(row.state)]
      if (note) awaiting.push({ kind: 'finding', id: str(row.id), title: str(row.title, 'Candidate finding'), note,
        state: str(row.state), target: { kind: 'view', view: 'investigation' } })
    }
    const unsigned = drafts.filter(row => str(row.id) && !signed.has(str(row.id)))
    for (const row of unsigned) awaiting.push({ kind: 'report', id: str(row.id), title: str(row.title, 'Report draft'),
      note: 'Revision ' + String(row.revision ?? '?') + ' · awaiting sign-off', state: 'draft', target: { kind: 'report', id: str(row.id) } })
    const latest = [...unsigned].reverse()[0] ?? [...drafts].reverse().find(row => str(row.id))
    if (unsigned.length) steps.push({ key: 'report', label: 'Open the report draft', state: 'ready',
      note: plural(unsigned.length, 'draft') + ' awaiting human sign-off.',
      action: { label: 'Open the report draft', target: { kind: 'report', id: str(latest!.id) } } })
    else if (drafts.length && latest) steps.push({ key: 'report', label: 'Open the report draft', state: 'done',
      note: plural(drafts.length, 'signed report'), action: { label: 'Open the signed report', target: { kind: 'report', id: str(latest.id) } } })
    else if (findings.length) steps.push({ key: 'report', label: 'Open the report draft', state: 'ready',
      note: plural(findings.length, 'verification record') + ' can be selected for a draft.',
      action: { label: 'Prepare a draft in the research workspace', target: { kind: 'view', view: 'workspace' } } })
    else steps.push({ key: 'report', label: 'Open the report draft', state: 'waiting',
      note: 'A draft selects recorded verification records; none is recorded yet.',
      action: evidence.length ? { label: 'Inspect evidence and findings', target: { kind: 'view', view: 'investigation' } } : null })
  }

  // The next action is the first unfinished step. An unknown step blocks the steps after it.
  const next = steps.find(step => step.state !== 'done') ?? null
  return { steps, next, awaiting: awaiting.filter(item => item.id), recent }
}
