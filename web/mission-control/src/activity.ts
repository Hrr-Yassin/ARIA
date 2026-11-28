// Event activity strip: retained records counted per time bucket and stacked by source.
// Selecting a bucket narrows the timeline below to that window. Counts are of retained records
// only; ring retention limits mean an empty bucket is "nothing retained", not "nothing happened".
import type { TimelineEvent } from './api'
import { button, count, el, human } from './dom'

export type Window = { from: number; to: number } | null
const sources: TimelineEvent['source'][] = ['team', 'campaign', 'worker', 'approval', 'authorization', 'model']
const steps = [60e3, 5 * 60e3, 15 * 60e3, 30 * 60e3, 3600e3, 3 * 3600e3, 6 * 3600e3, 12 * 3600e3, 86400e3, 2 * 86400e3, 7 * 86400e3, 30 * 86400e3]
const format = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
const stamp = (time: number) => format.format(time)
const span = (from: number, to: number) => format.formatRange(new Date(from), new Date(to))

export function activityStrip(events: TimelineEvent[], selected: Window, choose: (window: Window) => void): HTMLElement {
  const times = events.map(event => Date.parse(event.timestamp)).filter(Number.isFinite)
  if (!times.length) return el('div', 'activity-strip is-empty')
  const min = Math.min(...times)
  const max = Math.max(...times)
  const step = steps.find(size => (max - min) / size <= 56) ?? steps[steps.length - 1]
  const start = Math.floor(min / step) * step
  const total = Math.floor((max - start) / step) + 1
  const buckets = Array.from({ length: total }, (_, index) => ({ from: start + index * step, to: start + (index + 1) * step,
    counts: Object.fromEntries(sources.map(source => [source, 0])) as Record<string, number>, total: 0 }))
  for (const event of events) {
    const time = Date.parse(event.timestamp)
    if (!Number.isFinite(time)) continue
    const bucket = buckets[Math.min(total - 1, Math.floor((time - start) / step))]
    bucket.counts[event.source] += 1
    bucket.total += 1
  }
  const peak = Math.max(1, ...buckets.map(bucket => bucket.total))
  const width = 1000
  const height = 72
  const slot = width / total
  const gap = Math.min(4, slot * 0.18)
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`)
  svg.setAttribute('preserveAspectRatio', 'none')
  svg.setAttribute('role', 'group')
  svg.setAttribute('aria-label', 'Retained records over time by source')
  buckets.forEach((bucket, index) => {
    const group = document.createElementNS(ns, 'g')
    group.setAttribute('class', 'activity-bucket' + (selected && selected.from === bucket.from ? ' is-selected' : '') +
      (bucket.total ? '' : ' is-zero'))
    const hit = document.createElementNS(ns, 'rect')
    hit.setAttribute('class', 'activity-hit')
    hit.setAttribute('x', String(index * slot))
    hit.setAttribute('y', '0')
    hit.setAttribute('width', String(slot))
    hit.setAttribute('height', String(height))
    group.append(hit)
    let y = height
    for (const source of sources) {
      const value = bucket.counts[source]
      if (!value) continue
      const barHeight = Math.max(2, (value / peak) * (height - 6))
      y -= barHeight
      const bar = document.createElementNS(ns, 'rect')
      bar.setAttribute('class', 'activity-bar')
      bar.dataset.source = source
      bar.setAttribute('x', String(index * slot + gap / 2))
      bar.setAttribute('width', String(Math.max(1, slot - gap)))
      bar.setAttribute('y', String(y))
      bar.setAttribute('height', String(barHeight))
      group.append(bar)
    }
    const parts = sources.filter(source => bucket.counts[source]).map(source => human(source) + ' ' + bucket.counts[source])
    const label = span(bucket.from, bucket.to) + ': ' + (bucket.total ? count(bucket.total) + ' retained ' +
      (bucket.total === 1 ? 'record' : 'records') + ' (' + parts.join(', ') + ')' : 'no retained records')
    const title = document.createElementNS(ns, 'title')
    title.textContent = label
    group.append(title)
    if (bucket.total) {
      group.setAttribute('role', 'button')
      group.setAttribute('tabindex', '0')
      group.setAttribute('aria-label', label + '. Show only this window')
      group.setAttribute('aria-pressed', String(Boolean(selected && selected.from === bucket.from)))
      const pick = () => choose(selected && selected.from === bucket.from ? null : { from: bucket.from, to: bucket.to })
      group.addEventListener('click', pick)
      group.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); pick() }
      })
    }
    svg.append(group)
  })
  const present = sources.filter(source => buckets.some(bucket => bucket.counts[source]))
  const totals = Object.fromEntries(present.map(source => [source, buckets.reduce((sum, bucket) => sum + bucket.counts[source], 0)]))
  const legend = el('div', 'activity-legend', ...present.map(source => {
    const key = el('span', 'activity-key', el('i', ''), human(source), el('strong', '', count(totals[source])))
    key.dataset.source = source
    return key
  }))
  const stepLabel = step >= 86400e3 ? (step / 86400e3) + ' day' : step >= 3600e3 ? (step / 3600e3) + ' h' : (step / 60e3) + ' min'
  const axis = el('div', 'activity-axis', el('span', '', stamp(start)),
    el('span', 'subtle', 'Each bar spans ' + stepLabel + (selected ? '' : ' · select a bar to narrow the timeline')),
    el('span', '', stamp(buckets[total - 1].to)))
  const chosen = selected ? el('div', 'activity-selection', el('span', '', 'Showing ' + span(selected.from, selected.to)),
    button('Clear time filter', () => choose(null), 'text-button')) : null
  return el('div', 'activity-strip', legend, el('div', 'activity-plot', svg), axis, chosen)
}
