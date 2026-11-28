import { object, rows, text } from './api'

const reviewHeaders = [
  'Content-Security-Policy',
  'Content-Security-Policy-Report-Only',
  'Strict-Transport-Security',
  'X-Content-Type-Options',
  'X-Frame-Options',
  'Referrer-Policy',
  'Permissions-Policy',
]

export function summarizeResponseHeaders(entries: unknown[]) {
  const counts = new Map(reviewHeaders.map(name => [name.toLowerCase(), 0]))
  let recordedResponses = 0
  for (const entry of entries) {
    const response = object(object(entry)?.response)
    const status = response?.status
    if (typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599 ||
        !Array.isArray(response?.headers)) continue
    recordedResponses += 1
    const names = new Set(rows(response.headers).map(header => text(header.name).toLowerCase()))
    for (const name of names) {
      const count = counts.get(name)
      if (count !== undefined) counts.set(name, count + 1)
    }
  }
  return {
    recordedResponses,
    counts: reviewHeaders.map(name => ({ name, count: counts.get(name.toLowerCase()) ?? 0 })),
  }
}
