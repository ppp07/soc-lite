import { describe, expect, it } from 'vitest'

import { hasHiddenCharacters, isHiddenCodePoint, visibleText } from './safeText'

const cp = (n: number) => String.fromCodePoint(n)

describe('visibleText', () => {
  it('leaves ordinary text, markup and non-Latin scripts alone', () => {
    for (const s of ['GET /a?b=1', '<img src=x onerror=alert(1)>', '日本語 ñ é', '😀', '']) {
      expect(visibleText(s)).toBe(s)
    }
  })

  it('marks escape, NUL and other controls instead of passing them through', () => {
    expect(visibleText(`a${cp(0x1b)}[31mb`)).toBe('a‹U+001B›[31mb')
    expect(visibleText(`x${cp(0)}y`)).toBe('x‹U+0000›y')
    expect(visibleText(cp(0x7f))).toBe('‹U+007F›')
    expect(visibleText(cp(0x85))).toBe('‹U+0085›')
  })

  it('marks right-to-left overrides, so a name cannot read backwards', () => {
    const spoof = `invoice${cp(0x202e)}gpj.exe`
    expect(visibleText(spoof)).toBe('invoice‹U+202E›gpj.exe')
    expect(visibleText(spoof)).not.toContain(cp(0x202e))
  })

  it('marks zero-width and joiner characters that make two strings look equal', () => {
    for (const code of [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0xad, 0x2066, 0x2069, 0x061c]) {
      expect(visibleText(`a${cp(code)}b`)).toContain('‹U+')
      expect(visibleText(`a${cp(code)}b`)).not.toContain(cp(code))
    }
  })

  it('marks line separators, and line breaks unless multiline', () => {
    expect(visibleText('a\nb')).toBe('a‹U+000A›b')
    expect(visibleText('a\tb')).toBe('a‹U+0009›b')
    expect(visibleText(`a${cp(0x2028)}b`)).toBe('a‹U+2028›b')
    expect(visibleText('a\nb\tc', { multiline: true })).toBe('a\nb\tc')
    // Even multiline keeps the dangerous ones visible.
    expect(visibleText(`a\n${cp(0x202e)}`, { multiline: true })).toBe('a\n‹U+202E›')
  })

  it('does not split astral characters', () => {
    expect(visibleText(`${cp(0x1f600)}${cp(0x1b)}${cp(0x1f600)}`)).toBe('😀‹U+001B›😀')
  })
})

describe('hasHiddenCharacters', () => {
  it('is true for any control, including line breaks and tabs', () => {
    expect(hasHiddenCharacters('a\nb')).toBe(true)
    expect(hasHiddenCharacters('a\tb')).toBe(true)
    expect(hasHiddenCharacters(`a${cp(0x202e)}`)).toBe(true)
    expect(hasHiddenCharacters('/plain/path?x=1')).toBe(false)
    expect(hasHiddenCharacters('naïve 日本語')).toBe(false)
  })
  it('classifies the boundaries of each range', () => {
    expect(isHiddenCodePoint(0x1f)).toBe(true)
    expect(isHiddenCodePoint(0x20)).toBe(false)
    expect(isHiddenCodePoint(0x7e)).toBe(false)
    expect(isHiddenCodePoint(0x7f)).toBe(true)
    expect(isHiddenCodePoint(0x9f)).toBe(true)
    expect(isHiddenCodePoint(0xa0)).toBe(false)
    expect(isHiddenCodePoint(0x200a)).toBe(false)
    expect(isHiddenCodePoint(0x200b)).toBe(true)
    expect(isHiddenCodePoint(0x206f)).toBe(true)
    expect(isHiddenCodePoint(0x2070)).toBe(false)
  })
})
