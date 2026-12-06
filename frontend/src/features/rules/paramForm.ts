import { describeBounds, type NumberBounds, type ParamField } from './paramSchema'

/** What the form holds while editing: text for numbers (so "1." can be typed), real values elsewhere. */
export interface TierDraft {
  count: string
  level: string
}
export type DraftValue = string | boolean | readonly string[] | readonly TierDraft[]
export type Draft = Readonly<Record<string, DraftValue>>
/** Messages by field name; a tier row's problem is under `name.<row index>`. */
export type Errors = Readonly<Record<string, string>>

type Json = Record<string, unknown>
/** A string or a number as text; anything else is empty (never "[object Object]"). */
export const asText = (v: unknown): string =>
  typeof v === 'string' ? v : typeof v === 'number' ? String(v) : ''

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)

export function toDraft(fields: readonly ParamField[], params: Json): Draft {
  const draft: Record<string, DraftValue> = {}
  for (const f of fields) {
    const value = params[f.name]
    switch (f.kind) {
      case 'integer':
      case 'number':
        draft[f.name] = typeof value === 'number' ? String(value) : ''
        break
      case 'boolean':
        draft[f.name] = value === true
        break
      case 'enum':
        draft[f.name] = typeof value === 'string' ? value : ''
        break
      case 'enumList':
        draft[f.name] = Array.isArray(value) ? value.filter((v) => typeof v === 'string') : []
        break
      case 'tiers': {
        const rows = isObject(value) && Array.isArray(value['tiers']) ? value['tiers'] : []
        draft[f.name] = rows.filter(isObject).map((r) => ({
          count: asText(r[f.tiers.countName]),
          level: asText(r[f.tiers.levelName]),
        }))
        break
      }
      case 'unsupported':
        break
    }
  }
  return draft
}

const INTEGER = /^-?\d+$/
const DECIMAL = /^-?(\d+(\.\d*)?|\.\d+)$/

function outOfBounds(n: number, b: NumberBounds): boolean {
  return (
    (b.min !== undefined && n < b.min) ||
    (b.max !== undefined && n > b.max) ||
    (b.exclusiveMin !== undefined && n <= b.exclusiveMin) ||
    (b.exclusiveMax !== undefined && n >= b.exclusiveMax)
  )
}

function numberProblem(text: string, integer: boolean, b: NumberBounds): string | null {
  const t = text.trim()
  if (t === '') return 'Enter a value.'
  if (!(integer ? INTEGER : DECIMAL).test(t)) {
    return integer ? 'Enter a whole number.' : 'Enter a number.'
  }
  const n = Number(t)
  if (!Number.isFinite(n) || (integer && !Number.isSafeInteger(n))) return 'Enter a smaller number.'
  if (outOfBounds(n, b)) return `Must be ${describeBounds(b) ?? 'within the allowed range'}.`
  return null
}

/** The same limits the backend enforces, taken from its schema. The server remains the authority. */
export function validateDraft(fields: readonly ParamField[], draft: Draft): Errors {
  const errors: Record<string, string> = {}
  for (const f of fields) {
    const value = draft[f.name]
    switch (f.kind) {
      case 'integer':
      case 'number': {
        const problem = numberProblem(asText(value), f.kind === 'integer', f.bounds)
        if (problem) errors[f.name] = problem
        break
      }
      case 'enum':
        if (typeof value !== 'string' || !f.options.includes(value))
          errors[f.name] = 'Choose a value.'
        break
      case 'enumList': {
        const list = Array.isArray(value) ? value : []
        if (list.length < f.minItems) errors[f.name] = `Choose at least ${f.minItems}.`
        else if (list.length > f.maxItems) errors[f.name] = `Choose at most ${f.maxItems}.`
        break
      }
      case 'tiers': {
        const rows = (Array.isArray(value) ? value : []) as readonly TierDraft[]
        const t = f.tiers
        if (rows.length < t.minRows) errors[f.name] = `At least ${t.minRows} level is required.`
        else if (rows.length > t.maxRows)
          errors[f.name] = `At most ${t.maxRows} levels are allowed.`
        let previousCount: number | null = null
        let previousRank = -1
        rows.forEach((row, i) => {
          const problem = numberProblem(row.count, true, t.count)
          if (problem) {
            errors[`${f.name}.${i}`] = problem
            return
          }
          const count = Number(row.count)
          const rank = t.levels.indexOf(row.level)
          if (rank < 0) {
            errors[`${f.name}.${i}`] = 'Choose a severity.'
          } else if (previousCount !== null && (count <= previousCount || rank <= previousRank)) {
            errors[`${f.name}.${i}`] =
              'Each level must have a higher count and a higher severity than the one before.'
          }
          previousCount = count
          previousRank = rank
        })
        break
      }
      case 'boolean':
      case 'unsupported':
        break
    }
  }
  return errors
}

/** The value to send for one field. Call only on a draft that passed `validateDraft`. */
function valueOf(f: ParamField, draft: Draft): unknown {
  const value = draft[f.name]
  switch (f.kind) {
    case 'integer':
    case 'number':
      return Number(asText(value).trim())
    case 'tiers':
      return {
        tiers: ((Array.isArray(value) ? value : []) as readonly TierDraft[]).map((r) => ({
          [f.tiers.countName]: Number(r.count.trim()),
          [f.tiers.levelName]: r.level,
        })),
      }
    default:
      return value
  }
}

/** Order-insensitive for object keys, sensitive for list order (tier order matters). */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (isObject(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(',')}}`
  }
  return JSON.stringify(value)
}

/**
 * Only the parameters that differ from `current`. The server merges these over the stored values,
 * so everything left out stays exactly as it is (including parameters this form cannot edit).
 */
export function changedParams(fields: readonly ParamField[], draft: Draft, current: Json): Json {
  const changes: Record<string, unknown> = {}
  for (const f of fields) {
    if (f.kind === 'unsupported') continue
    const next = valueOf(f, draft)
    if (canonical(next) !== canonical(current[f.name])) changes[f.name] = next
  }
  return changes
}
