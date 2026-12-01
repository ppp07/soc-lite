import { describe, expect, it } from 'vitest'

import { safeReturnPath, toPath } from './returnTo'

const FALLBACK = '/dashboard'

describe('safeReturnPath', () => {
  it.each(['/alerts', '/alerts?status=open&limit=10', '/incidents/abc#notes', '/'])(
    'keeps the in-app path %s',
    (path) => {
      expect(safeReturnPath(path, FALLBACK)).toBe(path)
    },
  )

  it.each([
    'https://evil.test/',
    'http://evil.test',
    '//evil.test/path',
    '/\\evil.test',
    '/\t/evil.test',
    '/a\nb',
    'javascript:alert(1)',
    'alerts',
    '',
    '/login',
    '/login?x=1',
    '/login/extra',
    null,
    undefined,
    42,
    { href: '/alerts' },
  ])('falls back for %j', (value) => {
    expect(safeReturnPath(value, FALLBACK)).toBe(FALLBACK)
  })

  it('builds a path with query and hash', () => {
    expect(toPath({ pathname: '/alerts', search: '?a=1', hash: '#x' })).toBe('/alerts?a=1#x')
    expect(toPath({ pathname: '/alerts' })).toBe('/alerts')
  })
})
