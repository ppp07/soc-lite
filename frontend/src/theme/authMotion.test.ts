// @vitest-environment node
/// <reference types="node" />
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), 'utf8')

describe('sign-in motion', () => {
  it('collapses every animation and transition under prefers-reduced-motion', () => {
    expect(read('./base.css')).toMatch(
      /prefers-reduced-motion: reduce[\s\S]*animation-duration: 0\.01ms[\s\S]*transition-duration: 0\.01ms/,
    )
  })

  it('uses only the shared, short, finite animations (no loops except the loading pulse/spinner)', () => {
    const files = [
      '../features/auth/AuthScreen.tsx',
      '../features/auth/AuthForm.tsx',
      '../layouts/AuthLayout.tsx',
    ].flatMap((f) => {
      try {
        return [read(f)]
      } catch {
        return []
      }
    })
    const used = new Set(files.flatMap((c) => [...c.matchAll(/animate-[\w-]+/g)].map((m) => m[0])))
    const allowed = new Set([
      'animate-fade-in',
      'animate-rise-in',
      'animate-settle',
      'animate-pulse',
    ])
    for (const name of used) expect(allowed.has(name), name).toBe(true)
  })

  it('declares the entrance keyframes once, as tokens, with no animation library', () => {
    const css = read('./tokens.css')
    expect(css).toMatch(/--animate-rise-in:/)
    expect(css).toMatch(/@keyframes rise-in/)
    const pkg = JSON.parse(read('../../package.json')) as { dependencies: Record<string, string> }
    expect(
      Object.keys(pkg.dependencies).filter((d) => /motion|framer|gsap|animejs/.test(d)),
    ).toEqual([])
  })
})
