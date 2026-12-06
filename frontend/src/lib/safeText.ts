/**
 * Make untrusted text safe to read, not just safe to insert.
 *
 * React already renders strings as text, so markup in a log line is shown as characters, never run.
 * What text alone cannot stop is *visual* deception: an ESC or NUL byte, a right-to-left override
 * (U+202E) that makes "gpj.exe" look like "exe.jpg", or a zero-width space that makes two different
 * paths look identical. Those characters are replaced with a visible marker such as U+202E in angle
 * quotes, so what an analyst reads is what is stored. Line breaks and tabs are kept only when
 * `multiline` is set.
 *
 * Written with numeric code point ranges (not regular expressions with escapes) so the ranges
 * are explicit and reviewable.
 */

/** Ranges [first, last] of code points that are controls or that reorder, join or hide text. */
const HIDDEN_RANGES: readonly (readonly [number, number])[] = [
  [0x00, 0x08],
  [0x0b, 0x0c],
  [0x0e, 0x1f],
  [0x7f, 0x9f], // C0 and C1 controls (tab, line feed and carriage return are handled apart)
  [0xad, 0xad], // soft hyphen
  [0x61c, 0x61c], // Arabic letter mark
  [0x180e, 0x180e],
  [0x200b, 0x200f], // zero-width space and joiners, left/right marks
  [0x2028, 0x202e], // line/paragraph separators and the embedding and override controls
  [0x2060, 0x206f], // word joiner, invisible operators, isolates, deprecated format controls
  [0xfeff, 0xfeff], // byte order mark / zero-width no-break space
  [0xfff9, 0xfffb], // interlinear annotation controls
]

const WHITESPACE_CONTROLS = new Set([0x09, 0x0a, 0x0d])

export function isHiddenCodePoint(cp: number, { allowWhitespace = false } = {}): boolean {
  if (WHITESPACE_CONTROLS.has(cp)) return !allowWhitespace
  return HIDDEN_RANGES.some(([first, last]) => cp >= first && cp <= last)
}

/** True when the text holds any control or invisible character, line breaks and tabs included. */
export function hasHiddenCharacters(value: string): boolean {
  for (const char of value) if (isHiddenCodePoint(char.codePointAt(0) ?? 0)) return true
  return false
}

const marker = (cp: number): string => `‹U+${cp.toString(16).toUpperCase().padStart(4, '0')}›`

export function visibleText(value: string, options: { multiline?: boolean } = {}): string {
  let out = ''
  for (const char of value) {
    const cp = char.codePointAt(0) ?? 0
    out += isHiddenCodePoint(cp, { allowWhitespace: options.multiline === true })
      ? marker(cp)
      : char
  }
  return out
}
