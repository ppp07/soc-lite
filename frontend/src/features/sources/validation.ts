/** The backend's own patterns (`SourceName`, `AppName`, `Description`); the server still decides. */
export const SOURCE_NAME = /^[a-z0-9][a-z0-9._-]{1,62}$/
export const APP_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/
export const MAX_APPS = 50
export const MAX_DESCRIPTION = 500
export const KEY_NAME = /^[A-Za-z0-9 ._-]{1,80}$/
export const MAX_GRACE_HOURS = 168

/** Applications are typed separated by commas, spaces or new lines; lower-cased like the API does. */
export function parseApps(text: string): { apps: string[]; invalid: string[] } {
  const seen = new Set<string>()
  const invalid: string[] = []
  for (const raw of text.split(/[\s,]+/)) {
    const app = raw.trim().toLowerCase()
    if (app === '') continue
    if (!APP_NAME.test(app)) invalid.push(raw.trim())
    else seen.add(app)
  }
  return { apps: [...seen], invalid }
}

export function appsProblem(text: string): string | null {
  const { apps, invalid } = parseApps(text)
  if (invalid.length > 0) {
    const shown = invalid
      .slice(0, 3)
      .map((v) => `“${v.slice(0, 24)}”`)
      .join(', ')
    return `Not a valid application name: ${shown}. Use lower-case letters, digits, dot, underscore and hyphen, starting with a letter or digit (up to 64).`
  }
  if (apps.length > MAX_APPS) return `At most ${MAX_APPS} applications.`
  return null
}

export const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i])
