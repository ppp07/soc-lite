export const LOGIN_PATH = '/login'
/** The administrator entry point. A UX distinction only: the API decides who is an admin. */
export const ADMIN_LOGIN_PATH = '/login/admin'

interface Located {
  pathname: string
  search?: string
  hash?: string
}

/**
 * Only same-origin, in-app paths may be used as a post-login destination. The value travels in
 * router state (never in the URL), but is validated anyway: `//evil.test`, `/\evil.test`,
 * absolute URLs and the login page itself are rejected, so this can never become an open redirect.
 */
export function safeReturnPath(value: unknown, fallback: string): string {
  if (typeof value !== 'string') return fallback
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return fallback
  // Control characters (tab/newline are stripped by URL parsers: `/\t/evil.test`).
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(value)) return fallback
  const path = value.split(/[?#]/)[0]
  if (path === LOGIN_PATH || path?.startsWith(`${LOGIN_PATH}/`)) return fallback
  return value
}

export const toPath = ({ pathname, search = '', hash = '' }: Located): string =>
  `${pathname}${search}${hash}`

/** Why the visitor is on a sign-in page. Only these two literals are ever honoured. */
export type LoginReason = 'expired' | 'signed-out'

export interface LoginState {
  from?: string
  reason?: LoginReason
}

/** Router state is not trusted input: read it field by field, keeping only known values. */
export function readLoginState(state: unknown): { from: string; reason: LoginReason | null } {
  const raw = (typeof state === 'object' && state !== null ? state : {}) as Record<string, unknown>
  return {
    from: safeReturnPath(raw.from, ''),
    reason: raw.reason === 'expired' || raw.reason === 'signed-out' ? raw.reason : null,
  }
}
