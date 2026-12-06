import { visibleText } from '../../lib/safeText'

/**
 * The server already drops sensitive-looking keys at read time. This is a second, independent layer
 * in the page: any key that still looks like a secret has its value hidden, and any string shaped
 * like an API key is hidden wherever it appears, so a gap in either layer does not put a secret on
 * screen. Hiding happens before the text is built, so a hidden value is never in the DOM.
 */
const SECRET_KEY =
  /(password|passwd|secret|token|api[_-]?key|authorization|cookie|hash|credential_value)/i
const KEY_SHAPE = /\bsoc_[a-z]+_[A-Za-z0-9_-]{16,}/g
export const HIDDEN = '[hidden]'

export function maskSecrets(value: unknown, depth = 0): { value: unknown; masked: number } {
  if (typeof value === 'string') {
    const out = value.replace(KEY_SHAPE, HIDDEN)
    return { value: out, masked: out === value ? 0 : 1 }
  }
  if (depth > 8 || value === null || typeof value !== 'object') return { value, masked: 0 }
  let masked = 0
  if (Array.isArray(value)) {
    const items = value.map((v) => {
      const r = maskSecrets(v, depth + 1)
      masked += r.masked
      return r.value
    })
    return { value: items, masked }
  }
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_KEY.test(k)) {
      out[k] = HIDDEN
      masked += 1
    } else {
      const r = maskSecrets(v, depth + 1)
      out[k] = r.value
      masked += r.masked
    }
  }
  return { value: out, masked }
}

/** Pretty JSON of the (masked) details, with control and direction characters made visible. */
export function detailsText(details: Record<string, unknown>): { text: string; masked: number } {
  const { value, masked } = maskSecrets(details)
  const sorted = sortKeys(value)
  return { text: visibleText(JSON.stringify(sorted, null, 2), { multiline: true }), masked }
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys)
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, sortKeys(v)]),
    )
  }
  return value
}
