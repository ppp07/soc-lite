import { describe, expect, it } from 'vitest'

import config from '../vite.config'

describe('build config', () => {
  it('never inlines fonts, because the CSP forbids data: fonts', () => {
    const limit = (
      config.build as { assetsInlineLimit: (f: string, c: unknown) => boolean | undefined }
    ).assetsInlineLimit
    expect(limit('inter-latin-400.woff2', {})).toBe(false)
    expect(limit('x.woff', {})).toBe(false)
    expect(limit('logo.svg', {})).toBeUndefined()
  })
})
