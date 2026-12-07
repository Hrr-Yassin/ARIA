export type OrgRole = 'admin' | 'engineer' | 'reviewer' | 'viewer'
export type Profile = { user_id: string; username: string; role: string }
export type Organization = { id: string; name: string; role: OrgRole }
export type Member = { user_id: string; username: string; role: OrgRole }
export type Engagement = {
  id: string; name: string; organization_id: string; owner_id: string
  scope: string[]; authorization: string; status: string
}
export type Observation = { title: string; description: string; severity: string }
export type Evidence = {
  id: string; asset: string; format: string; source: string; sha256: string; summary: string
  version: number; created_at: string; expires_at: string; available: boolean; observation_count: number
}
export type EvidenceDetail = Evidence & { observations: Observation[] }
export type Finding = {
  id: string; title: string; description: string; severity: string; asset: string
  verification_status: string; remediation_status: string; revision: number
  evidence_id: string; observation_index: number; evidence_sha256: string
  reviewer_id: string | null; remediation_owner_id: string | null; verified_by: string | null; verified_at: string | null
  created_at: string; updated_at: string; recommendation: string; business_impact: string; technical_impact: string
  cvss_score: number | null; cwe: string | null; available_actions: string[]
}
export type FindingEvent = {
  revision: number; action: string; actor_id: string; note: string; created_at: string
  verification_status: string; remediation_status: string; evidence_id: string | null; evidence_sha256: string | null
}
export type FindingPage = { findings: Finding[]; offset: number; limit: number; total: number }
export type Report = { id: string; title: string; signed_by: string; created_at: string }
export type ReportPreview = { sha256: string; document: Record<string, unknown> }
export type AuditEntry = { action: string; actor_id: string; record_id: string; created_at: string }

export class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}

let bearer = ''
const prefix = '/api/workspace'
function messageFor(detail: unknown): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map(error => {
    if (typeof error === 'string') return error
    const path = Array.isArray(error?.loc) ? error.loc.filter((x: string) => x !== 'body').join('.') : ''
    return [path, error?.msg].filter(Boolean).join(' — ')
  }).filter(Boolean).join('. ')
  if (detail && typeof detail === 'object' && 'message' in detail) return String(detail.message)
  return ''
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers)
  if (bearer) headers.set('Authorization', 'Bearer ' + bearer)
  if (init.body) headers.set('Content-Type', 'application/json')
  const response = await fetch(path, { ...init, headers, credentials: 'same-origin', cache: 'no-store' })
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    throw new ApiError(response.status, messageFor(payload?.detail) || 'Request failed (HTTP ' + response.status + ').')
  }
  return response
}

export async function signIn(username: string, password: string): Promise<Profile> {
  const login = await request('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) })
  return acceptSession(await login.json())
}

export async function restoreSession(): Promise<Profile> {
  const response = await request(prefix + '/session', { method: 'POST', headers: { 'X-ARIA-Session': '1' } })
  return acceptSession(await response.json())
}

function acceptSession(session: Profile & { token: string }): Profile {
  if (!session.token || !session.user_id || !session.username) throw new Error('Incomplete sign-in response.')
  bearer = session.token
  return { user_id: session.user_id, username: session.username, role: session.role }
}
export function forgetSession(): void { bearer = '' }
export async function signOut(): Promise<void> {
  await request('/api/logout', { method: 'POST' })
  forgetSession()
}
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await request(prefix + path, body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) })
  return response.json()
}
export function engagementPath(id: string): string { return '/engagements/' + encodeURIComponent(id) }
export function organizationPath(id: string): string { return '/organizations/' + encodeURIComponent(id) }

export async function listAll<T>(path: string): Promise<T[]> {
  const result: T[] = []
  const limit = 100
  for (let offset = 0; ; offset += limit) {
    const page = await api<T[]>(path + '?limit=' + limit + '&offset=' + offset)
    if (!Array.isArray(page)) throw new Error('The server returned an invalid list.')
    result.push(...page)
    if (page.length < limit) return result
  }
}

export async function download(path: string, filename: string): Promise<void> {
  const response = await request(prefix + path)
  const url = URL.createObjectURL(await response.blob())
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
