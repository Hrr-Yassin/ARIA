// Pure value guards shared by every module. No DOM, network or class syntax, so the derivations
// built on them also run under Node's TypeScript stripping in tests/.
export type Json = Record<string, unknown>

export const object = (value: unknown): Json | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Json : null
export const text = (value: unknown, fallback = ''): string =>
  typeof value === 'string' && value.trim() ? value : fallback
export const number = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null
export const rows = (value: unknown): Json[] => Array.isArray(value) ? value.filter(item => object(item)) : []
export const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []
export const records = (value: unknown): Json[] => object(value) ? rows(Object.values(value as Json)) : rows(value)
