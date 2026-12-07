import { button, el, labelControl } from './dom'
import { ApiError } from './core-api'

export type Choice = readonly [string, string]
export type View = 'overview' | 'organizations' | 'engagements' | 'evidence' | 'findings' | 'remediation' | 'reports' | 'audit' | 'accounts'
export type Navigate = (view: View, changes?: Record<string, string | number | undefined>) => string

export function anchor(label: string, href: string, style = 'text-link'): HTMLAnchorElement {
  const a = el('a', style, label)
  a.href = href
  return a
}
export function textInput(name: string, required = true, value = '') {
  const input = el('input')
  input.name = name
  input.required = required
  input.value = value
  return input
}
export function textarea(name: string, required = true, value = '') {
  const area = el('textarea')
  area.name = name
  area.rows = 3
  area.required = required
  area.value = value
  return area
}
export function menu(name: string, choices: readonly Choice[], selected?: string): HTMLSelectElement {
  const select = el('select')
  select.name = name
  for (const [value, label] of choices) select.add(new Option(label, value))
  if (selected !== undefined) select.value = selected
  return select
}
export function check(label: string) {
  const input = el('input')
  input.type = 'checkbox'
  input.required = true
  return el('label', 'core-check', input, label)
}
export function field(label: string, control: HTMLElement, hint?: string) {
  const holder = labelControl(label, control)
  if (hint) holder.append(el('small', 'subtle', hint))
  return holder
}
export function submit(label: string, run: () => Promise<void>, ...items: Node[]): HTMLFormElement {
  const action = el('button', 'button primary', label)
  action.type = 'submit'
  const error = el('p', 'core-error')
  error.setAttribute('role', 'alert')
  const form = el('form', 'core-form', ...items, action, error)
  form.setAttribute('aria-label', label)
  form.addEventListener('submit', async event => {
    event.preventDefault()
    if (action.disabled || !form.reportValidity()) return
    action.disabled = true
    form.setAttribute('aria-busy', 'true')
    error.textContent = ''
    try {
      await run()
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && label !== 'Sign in') {
        window.dispatchEvent(new Event('core-signin-required'))
        return
      }
      error.textContent = errorMessage(e)
      if (e instanceof ApiError && e.status === 409) error.textContent += ' Refresh to check the latest state.'
    } finally {
      action.disabled = false
      form.removeAttribute('aria-busy')
    }
  })
  return form
}
export function errorMessage(error: unknown): string {
  return error instanceof TypeError ? 'Connection interrupted. Refresh to check the saved state before retrying.'
    : error instanceof Error ? error.message : 'The request could not be completed.'
}
export function table(headers: string[], rows: (string | Node)[][], empty: string) {
  if (!rows.length) return el('p', 'empty', empty)
  const titles = headers.map(label => {
    const header = el('th', '', label)
    header.scope = 'col'
    return header
  })
  return el('div', 'core-table-scroll', el('table', 'core-table', el('thead', '', el('tr', '', ...titles)),
    el('tbody', '', ...rows.map(cells => el('tr', '', ...cells.map(item => el('td', '', item)))))))
}
export const pageSize = 20
export function pager(page: number, more: boolean, href: (page: number) => string) {
  const row = el('nav', 'toolbar core-pager')
  row.setAttribute('aria-label', 'Record pages')
  if (page || more) {
    if (page) row.append(anchor('Previous page', href(page - 1), 'button small'))
    row.append(el('span', 'subtle', 'Page ' + (page + 1)))
    if (more) row.append(anchor('Next page', href(page + 1), 'button small'))
  }
  return row
}
export function details(label: string, content: Node, expanded = false) {
  const group = el('details', 'core-disclosure', el('summary', '', label), content)
  group.open = expanded
  return group
}
export function themeButton() {
  const current = () => document.documentElement.dataset.theme ?? 'dark'
  const theme = button('', () => {
    document.documentElement.dataset.theme = current() === 'dark' ? 'light' : 'dark'
    localStorage.setItem('aria-core-theme', current())
    update()
  }, 'button small')
  function update() { theme.textContent = current() === 'dark' ? 'Light theme' : 'Dark theme' }
  update()
  return theme
}
