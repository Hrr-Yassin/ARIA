// Activity lanes: one lane per agent role and each recorded task a mark at its creation time.
// Stored dependencies are arrows between marks. Hovering or focusing a mark lights up the work it
// depends on, the work that depends on it, and the evidence it cites. Everything drawn is a ledger
// record; marks without a recorded time sit at the right edge, hollow, and say so.
import { axisBottom, scaleTime, select, zoom, zoomIdentity, type D3ZoomEvent, type ScaleTime, type ZoomTransform } from 'd3'
import { button, el } from './dom'

export type LaneMark = { id: string; label: string; lane: string; state: string; time: number | null
  dependencies: string[]; evidence: string[]; note: string }
export type Lane = { id: string; label: string; state: string; count: number }
export type LaneEvidence = { id: string; label: string; time: number | null }
export type Lanes = { lanes: Lane[]; marks: LaneMark[]; evidence: LaneEvidence[]; label: string; motion: boolean
  inspect: (id: string) => void }

const right = 18
const top = 6
const axisHeight = 28
const rowHeight = 18
const lanePad = 10
const radius = 6
const maxRows = 8

type Placed = { id: string; key: string; lane: number; row: number; time: number | null; kind: 'task' | 'evidence' }

export function mountLanes(root: HTMLElement, data: Lanes) {
  const controls = el('div', 'graph-controls')
  const drawing = el('div', 'lanes-drawing')
  root.replaceChildren(controls, drawing)
  const times = [...data.marks.map(mark => mark.time), ...data.evidence.map(item => item.time)]
    .filter((time): time is number => time !== null)
  let lo = times.length ? Math.min(...times) : Date.now() - 3600_000
  let hi = times.length ? Math.max(...times) : Date.now()
  // A single burst of work still gets a readable span instead of a zero-width axis.
  if (hi - lo < 120_000) { lo -= 30 * 60_000; hi += 30 * 60_000 }
  const pad = (hi - lo) * 0.04
  lo -= pad
  hi += pad
  const lanes = [...data.lanes.map(lane => ({ ...lane, kind: 'Agent' as const })),
    ...(data.evidence.length ? [{ id: '__evidence', label: 'Evidence', state: 'recorded', count: data.evidence.length, kind: 'Evidence' as const }] : [])]
  const laneIndex = new Map(lanes.map((lane, index) => [lane.id, index]))
  const marks = data.marks.filter(mark => laneIndex.has(mark.lane))
  const markById = new Map(marks.map(mark => [mark.id, mark]))
  const evidenceById = new Map(data.evidence.map(item => [item.id, item]))
  const citing = new Map<string, string[]>()
  for (const mark of marks) for (const id of mark.evidence) if (evidenceById.has(id)) citing.set(id, [...(citing.get(id) ?? []), mark.id])
  const dependents = new Map<string, string[]>()
  for (const mark of marks) for (const id of mark.dependencies) if (markById.has(id)) dependents.set(id, [...(dependents.get(id) ?? []), mark.id])

  const svg = select(drawing).append('svg').attr('role', 'group').attr('aria-label', data.label)
  const defs = svg.append('defs')
  const arrowId = 'lanes-arrow-' + crypto.randomUUID()
  defs.append('marker').attr('id', arrowId).attr('viewBox', '0 0 10 10').attr('refX', 9).attr('refY', 5)
    .attr('markerUnits', 'userSpaceOnUse').attr('markerWidth', 8).attr('markerHeight', 8).attr('orient', 'auto')
    .append('path').attr('d', 'M0,0 L10,5 L0,10 Z').attr('class', 'lanes-arrowhead')
  const clipId = 'lanes-clip-' + crypto.randomUUID()
  const clip = defs.append('clipPath').attr('id', clipId).append('rect')
  const bands = svg.append('g').attr('class', 'lane-bands')
  const axisGroup = svg.append('g').attr('class', 'lanes-axis')
  const plot = svg.append('g').attr('clip-path', `url(#${clipId})`)
  const linkGroup = plot.append('g').attr('class', 'lane-links')
  const markGroup = plot.append('g').attr('class', 'lane-marks')
  const labelGroup = svg.append('g').attr('class', 'lane-labels')

  let width = 0
  let height = 0
  let gutter = 200
  let base: ScaleTime<number, number> = scaleTime()
  let current: ScaleTime<number, number> = scaleTime()
  let transform: ZoomTransform = zoomIdentity
  let placed: Placed[] = []
  let laneTop: number[] = []
  let laneHeight: number[] = []
  const behavior = zoom<SVGSVGElement, unknown>().scaleExtent([1, 400])
    .filter(event => event.type !== 'wheel' || event.ctrlKey)
    .on('zoom', (event: D3ZoomEvent<SVGSVGElement, unknown>) => { transform = event.transform; position() })

  const markY = (item: Placed) => laneTop[item.lane] + lanePad + item.row * rowHeight + rowHeight / 2
  const markX = (item: Placed) => current(new Date(item.time ?? hi))
  const placedById = new Map<string, Placed>()

  function pack() {
    placed = []
    const groups = new Map<number, Placed[]>()
    for (const mark of marks) {
      const lane = laneIndex.get(mark.lane)!
      groups.set(lane, [...(groups.get(lane) ?? []), { id: 't:' + mark.id, key: mark.id, lane, row: 0, time: mark.time, kind: 'task' }])
    }
    const evidenceLane = laneIndex.get('__evidence')
    if (evidenceLane !== undefined) groups.set(evidenceLane, data.evidence.map(item =>
      ({ id: 'e:' + item.id, key: item.id, lane: evidenceLane, row: 0, time: item.time, kind: 'evidence' })))
    const rows = new Map<number, number>()
    for (const [lane, items] of groups) {
      items.sort((a, b) => (a.time ?? hi) - (b.time ?? hi) || a.key.localeCompare(b.key))
      const ends: number[] = []
      for (const item of items) {
        const x = base(new Date(item.time ?? hi))
        let row = ends.findIndex(end => x - end >= radius * 2 + 3)
        if (row === -1 && ends.length < maxRows) row = ends.length
        // Past the row cap, reuse the row whose last mark is furthest left; overlap stays bounded.
        if (row === -1) row = ends.indexOf(Math.min(...ends))
        ends[row] = x
        item.row = row
      }
      rows.set(lane, ends.length)
      placed.push(...items)
    }
    let y = top
    laneTop = []
    laneHeight = []
    lanes.forEach((_, index) => {
      laneTop[index] = y
      laneHeight[index] = lanePad * 2 + Math.max(1, rows.get(index) ?? 0) * rowHeight
      y += laneHeight[index]
    })
    height = y + axisHeight
    placedById.clear()
    for (const item of placed) placedById.set(item.id, item)
  }

  function layout() {
    width = Math.max(280, drawing.clientWidth || 720)
    // Narrow screens give the label column about a third of the width so the time axis stays usable.
    gutter = width < 600 ? Math.max(92, Math.round(width * 0.34)) : 200
    const chars = Math.max(6, Math.floor((gutter - 46) / 6.6))
    base = scaleTime().domain([new Date(lo), new Date(hi)]).range([gutter, width - right])
    pack()
    svg.attr('width', width).attr('height', height).attr('viewBox', `0 0 ${width} ${height}`)
    clip.attr('x', gutter - radius - 2).attr('y', 0).attr('width', width - gutter - right + radius * 2 + 4).attr('height', height)
    behavior.extent([[gutter, 0], [width - right, height]]).translateExtent([[gutter, 0], [width - right, height]])

    bands.selectAll('rect').data(lanes).join('rect').attr('x', 0).attr('width', width)
      .attr('y', (_, index) => laneTop[index]).attr('height', (_, index) => laneHeight[index])
      .attr('class', (_, index) => 'lane-band' + (index % 2 ? ' is-alt' : ''))

    const label = labelGroup.selectAll<SVGGElement, typeof lanes[number]>('g').data(lanes, lane => lane.id).join(enter => {
      const group = enter.append('g')
      group.append('rect').attr('class', 'lane-hit')
      group.append('circle').attr('class', 'lane-dot').attr('r', 3.5)
      group.append('text').attr('class', 'lane-name')
      group.append('text').attr('class', 'lane-count')
      return group
    })
    label.attr('class', lane => 'lane-label' + (lane.kind === 'Agent' ? ' is-agent' : ''))
      .attr('data-state', lane => lane.state)
      .attr('transform', (_, index) => `translate(0,${laneTop[index]})`)
      .attr('role', lane => lane.kind === 'Agent' ? 'button' : null)
      .attr('tabindex', lane => lane.kind === 'Agent' ? 0 : null)
      .attr('aria-label', lane => lane.kind === 'Agent' ? `${lane.label}, Agent, ${lane.state.replaceAll('_', ' ')}` : null)
    label.select('.lane-hit').attr('x', 2).attr('y', 2).attr('rx', 6).attr('width', gutter - 12)
      .attr('height', (_, index) => Math.max(0, laneHeight[index] - 4))
    label.select('.lane-dot').attr('cx', 14).attr('cy', lanePad + rowHeight / 2)
    label.select('.lane-name').attr('x', 26).attr('y', lanePad + rowHeight / 2).attr('dy', '0.35em')
      .text(lane => lane.label.length > chars ? lane.label.slice(0, chars - 1) + '…' : lane.label)
    label.select('.lane-count').attr('x', gutter - 18).attr('y', lanePad + rowHeight / 2).attr('dy', '0.35em')
      .text(lane => String(lane.count))
    label.selectAll('title').remove()
    label.append('title').text(lane => `${lane.label} · ${lane.count} ${lane.kind === 'Agent' ? 'recorded tasks' : 'catalogued records'}`)
    label.filter(lane => lane.kind === 'Agent')
      .on('click', (_, lane) => data.inspect('a:' + lane.id))
      .on('keydown', (event: KeyboardEvent, lane) => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); data.inspect('a:' + lane.id) }
      })

    const links: { source: string; target: string; kind: 'dependency' | 'evidence' }[] = []
    for (const mark of marks) {
      for (const id of mark.dependencies) if (markById.has(id)) links.push({ source: 't:' + id, target: 't:' + mark.id, kind: 'dependency' })
      for (const id of mark.evidence) if (evidenceById.has(id)) links.push({ source: 'e:' + id, target: 't:' + mark.id, kind: 'evidence' })
    }
    linkGroup.selectAll('path').data(links, link => (link as typeof links[number]).source + '>' + (link as typeof links[number]).target)
      .join('path').attr('class', link => 'lane-link is-' + link.kind)
      .attr('marker-end', link => link.kind === 'dependency' ? `url(#${arrowId})` : null)
      .attr('data-source', link => link.source).attr('data-target', link => link.target)

    const mark = markGroup.selectAll<SVGGElement, Placed>('g').data(placed, item => item.id).join(enter => {
      const group = enter.append('g')
      group.filter(item => item.kind === 'task').append('circle').attr('class', 'lane-halo').attr('r', radius + 4)
      group.filter(item => item.kind === 'task').append('circle').attr('class', 'lane-core').attr('r', radius)
      group.filter(item => item.kind === 'evidence').append('rect').attr('class', 'lane-core')
        .attr('x', -5).attr('y', -5).attr('width', 10).attr('height', 10).attr('transform', 'rotate(45)')
      group.append('title')
      return group
    })
    mark.attr('class', item => 'lane-mark is-' + item.kind + (item.time === null ? ' is-untimed' : ''))
      .attr('data-state', item => item.kind === 'task' ? markById.get(item.key)!.state : 'recorded')
      .attr('data-node', item => item.id)
      .attr('role', 'button').attr('tabindex', 0)
      .attr('aria-label', item => item.kind === 'task'
        ? `${markById.get(item.key)!.label}, Task, ${markById.get(item.key)!.state}`
        : `${evidenceById.get(item.key)!.label}, Evidence, recorded`)
    mark.select('title').text(item => {
      if (item.kind === 'evidence') {
        const record = evidenceById.get(item.key)!
        return record.label + '\nEvidence · ' + (record.time === null ? 'no catalogue time recorded' : new Date(record.time).toLocaleString())
      }
      const record = markById.get(item.key)!
      return record.label + '\n' + record.note + (record.time === null ? '\nNo creation time recorded' : '')
    })
    mark.on('click', (_, item) => data.inspect(item.id))
      .on('keydown', (event: KeyboardEvent, item) => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); data.inspect(item.id) }
      })
      .on('mouseenter focus', (_, item) => related(item))
      .on('mouseleave blur', () => related(null))
    position()
  }

  function curve(a: Placed, b: Placed) {
    const x1 = markX(a), y1 = markY(a), x2 = markX(b), y2 = markY(b)
    const dx = x2 - x1, dy = y2 - y1, length = Math.hypot(dx, dy) || 1
    // Stop short of the target mark so the arrowhead stays visible.
    const ex = x2 - (dx / length) * (radius + 2), ey = y2 - (dy / length) * (radius + 2)
    const bend = Math.max(18, Math.abs(dx) / 2)
    return `M${x1},${y1} C${x1 + bend},${y1} ${ex - bend * Math.sign(dx || 1)},${ey} ${ex},${ey}`
  }

  function position() {
    current = transform.rescaleX(base)
    markGroup.selectAll<SVGGElement, Placed>('g').attr('transform', item => `translate(${markX(item)},${markY(item)})`)
    linkGroup.selectAll<SVGPathElement, { source: string; target: string }>('path').attr('d', link => {
      const a = placedById.get(link.source), b = placedById.get(link.target)
      return a && b ? curve(a, b) : null
    })
    axisGroup.attr('transform', `translate(0,${height - axisHeight + 4})`)
      .call(axisBottom(current).ticks(Math.max(2, Math.floor((width - gutter) / 110))).tickSizeOuter(0))
  }

  function related(item: Placed | null) {
    root.classList.toggle('has-focus', item !== null)
    const ids = new Set<string>()
    if (item) {
      ids.add(item.id)
      if (item.kind === 'task') {
        const record = markById.get(item.key)!
        for (const id of record.dependencies) ids.add('t:' + id)
        for (const id of dependents.get(record.id) ?? []) ids.add('t:' + id)
        for (const id of record.evidence) ids.add('e:' + id)
      } else for (const id of citing.get(item.key) ?? []) ids.add('t:' + id)
    }
    markGroup.selectAll<SVGGElement, Placed>('g').classed('is-related', mark => ids.has(mark.id))
    linkGroup.selectAll<SVGPathElement, { source: string; target: string }>('path')
      .classed('is-related', link => item !== null && (link.source === item.id || link.target === item.id))
  }

  svg.call(behavior)
  const nudge = (scale: number) => svg.call(behavior.scaleBy, scale, [(gutter + width - right) / 2, height / 2])
  controls.append(button('Zoom in', () => nudge(1.6), 'button small'), button('Zoom out', () => nudge(1 / 1.6), 'button small'),
    button('Fit graph', () => svg.call(behavior.transform, zoomIdentity), 'button small'),
    el('small', '', 'Drag to pan the time axis · Ctrl + scroll to zoom · Hover a mark to trace its links'))
  layout()
  let frame = 0
  let measured = width
  const observer = new ResizeObserver(() => {
    cancelAnimationFrame(frame)
    frame = requestAnimationFrame(() => {
      const next = Math.max(280, drawing.clientWidth || 720)
      if (Math.abs(next - measured) < 2) return
      measured = next
      layout()
    })
  })
  observer.observe(drawing)
  root.classList.toggle('lanes-motion', data.motion && !matchMedia('(prefers-reduced-motion: reduce)').matches)
  root.dataset.renderer = 'svg'
  return () => { observer.disconnect(); cancelAnimationFrame(frame); svg.on('.zoom', null); svg.remove() }
}
