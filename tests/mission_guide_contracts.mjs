// Engagement path derivation (web/mission-control/src/guide-state.ts) against fixture reads.
// Run: node --experimental-strip-types tests/mission_guide_contracts.mjs
import assert from 'node:assert/strict'
import { engagementGuide } from '../web/mission-control/src/guide-state.ts'

const sid = 's1'
const ok = value => ({ state: 'available', value })
const session = ok({ session_id: sid, target: '192.0.2.10', scope: { targets: ['192.0.2.10'], exclusions: ['192.0.2.11'] } })
const capture = { id: 'c1', method: 'GET', destination: 'http://192.0.2.10/account', response_status: 200, imported_at: '2026-11-26T10:00:00Z' }
const traffic = ok({ session_id: sid, captures: [capture], next_before: null })
const emptyTeam = ok({ tasks: [], evidence: [], verification_findings: [], report_drafts: [], report_signoffs: [], evidence_conflicts: [] })
const team = extra => ok({ ...emptyTeam.value, ...extra })
const keys = guide => Object.fromEntries(guide.steps.map(step => [step.key, step.state]))
const evidence = [{ id: 'e1', session_id: sid, source_kind: 'chat', source_id: 'c1' }]
const review = (id, state, kind = 'analyze') => ({ id, session_id: sid, state, owner_role: 'correlation', internal_review: kind,
  objective: 'Does the account page leak another user?', evidence_inputs: ['e1'] })

// A new engagement with scope but no capture: the next action is the HAR import in Traffic.
let guide = engagementGuide({ sid, session, traffic: ok({ session_id: sid, captures: [], next_before: null }), team: emptyTeam })
assert.deepEqual(keys(guide), { scope: 'done', capture: 'ready', evidence: 'waiting', review: 'waiting', report: 'waiting' })
assert.equal(guide.next.key, 'capture')
assert.deepEqual(guide.next.action.target, { kind: 'view', view: 'traffic' })
assert.equal(guide.steps[0].note, '1 target · 1 exclusion')

// Without recorded scope, scope comes first and points to Settings.
guide = engagementGuide({ sid, session: ok({ session_id: sid, scope: {} }), traffic, team: emptyTeam })
assert.equal(guide.next.key, 'scope')
assert.deepEqual(guide.next.action.target, { kind: 'view', view: 'settings' })

// A retained capture that is not yet evidence opens that capture's saved inspection.
guide = engagementGuide({ sid, session, traffic, team: emptyTeam })
assert.equal(guide.next.key, 'evidence')
assert.deepEqual(guide.next.action.target, { kind: 'capture', id: 'c1' })
assert.deepEqual(guide.recent.map(item => item.id), ['c1'])
assert.match(guide.recent[0].note, /HTTP 200/)

// Catalogued evidence without a review: queue one from Investigation.
guide = engagementGuide({ sid, session, traffic, team: team({ evidence }) })
assert.equal(guide.next.key, 'review')
assert.deepEqual(guide.next.action.target, { kind: 'view', view: 'investigation' })

// Queued reviews come before conflicts; both are listed as awaiting work with their source.
guide = engagementGuide({ sid, session, traffic, team: team({ evidence, tasks: [review('t1', 'queued'), review('t9', 'queued', 'other')],
  evidence_conflicts: [{ id: 'x1', disposition: 'pending', reason: 'Status 200 versus 403' }, { id: 'x2', disposition: 'explained' }] }) })
assert.equal(guide.next.key, 'review')
assert.equal(guide.next.action.label, 'Run queued reviews in Tasks')
assert.deepEqual(guide.awaiting.map(item => [item.kind, item.id]), [['review', 't1'], ['conflict', 'x1']])

// Reviews of another engagement or of a campaign are not this engagement's saved-evidence reviews.
guide = engagementGuide({ sid, session, traffic, team: team({ evidence, tasks: [{ ...review('t2', 'queued'), session_id: 'other' },
  { ...review('t3', 'queued'), campaign_id: 'camp' }] }) })
assert.equal(guide.awaiting.length, 0)

// A finished review with findings and no draft: prepare the draft in the research workspace.
guide = engagementGuide({ sid, session, traffic, team: team({ evidence, tasks: [review('t1', 'analyzed')],
  verification_findings: [{ id: 'f1', title: 'IDOR on account', state: 'reproduced' }] }) })
assert.equal(keys(guide).review, 'done')
assert.equal(guide.next.key, 'report')
assert.deepEqual(guide.next.action.target, { kind: 'view', view: 'workspace' })
assert.deepEqual(guide.awaiting.map(item => [item.kind, item.note]), [['finding', 'Awaiting human review']])

// An unsigned draft opens directly; once signed, every step is done and no next action is claimed.
const draft = { id: 'r1', title: 'Pentest report', revision: 1 }
guide = engagementGuide({ sid, session, traffic, team: team({ evidence, tasks: [review('t1', 'completed')], verification_findings: [{ id: 'f1', state: 'reportable' }],
  report_drafts: [draft] }) })
assert.deepEqual(guide.next.action.target, { kind: 'report', id: 'r1' })
assert.ok(guide.awaiting.some(item => item.kind === 'report' && item.id === 'r1'))
guide = engagementGuide({ sid, session, traffic, team: team({ evidence, tasks: [review('t1', 'completed')], verification_findings: [{ id: 'f1', state: 'reportable' }],
  report_drafts: [draft], report_signoffs: [{ id: 'r1', report_id: 'r1' }] }) })
assert.equal(guide.next, null)
assert.ok(guide.steps.every(step => step.state === 'done'))

// Unavailable or denied reads are unknown, never done or empty, and the next action is to refresh.
guide = engagementGuide({ sid, session, traffic: { state: 'denied', value: null }, team: { state: 'unavailable', value: null } })
assert.deepEqual(keys(guide), { scope: 'done', capture: 'unknown', evidence: 'unknown', review: 'unknown', report: 'unknown' })
assert.equal(guide.next.key, 'capture')
assert.deepEqual(guide.next.action.target, { kind: 'refresh' })
assert.equal(guide.awaiting.length, 0)
guide = engagementGuide({ sid, session: { state: 'loading', value: null }, traffic, team: emptyTeam })
assert.equal(guide.next.key, 'scope')
assert.equal(guide.next.action, null, 'No action is offered while the read is loading')

// A read that belongs to a different engagement (a stale response after switching) is not used.
guide = engagementGuide({ sid, session, traffic: ok({ session_id: 'previous', captures: [capture], next_before: null }), team: emptyTeam })
assert.equal(keys(guide).capture, 'unknown')
assert.equal(guide.recent.length, 0)

console.log('Mission Control engagement path contracts passed')
