/**
 * Turns the JSON Schema the backend publishes for a rule's `params` into a description of form
 * fields. Nothing about any rule is written here: bounds, defaults, allowed values and sizes all
 * come from the schema. Only the *kinds* of field the backend's parameter models currently use are
 * understood; anything else becomes an `unsupported` field that is shown read-only, never edited
 * through a guess. The server still validates every update (ADR-0016 section 5).
 */

type Json = Record<string, unknown>

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)
const num = (v: unknown): number | undefined => (typeof v === 'number' ? v : undefined)
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined)
/** Docstring markup (``code``) from the backend's models, as plain text. */
const plain = (v: unknown): string | undefined => str(v)?.replaceAll('``', '')

export interface FieldBase {
  name: string
  label: string
  description?: string | undefined
}

export interface NumberBounds {
  min?: number | undefined
  max?: number | undefined
  /** The value must be strictly greater than this. */
  exclusiveMin?: number | undefined
  exclusiveMax?: number | undefined
}

export interface TierColumns {
  /** The numeric column of a tier row (its schema name and bounds). */
  countName: string
  count: NumberBounds
  levelName: string
  levels: readonly string[]
  minRows: number
  maxRows: number
}

export type ParamField =
  | (FieldBase & { kind: 'integer' | 'number'; bounds: NumberBounds })
  | (FieldBase & { kind: 'boolean' })
  | (FieldBase & { kind: 'enum'; options: readonly string[] })
  | (FieldBase & {
      kind: 'enumList'
      options: readonly string[]
      minItems: number
      maxItems: number
    })
  | (FieldBase & { kind: 'tiers'; tiers: TierColumns })
  | (FieldBase & { kind: 'unsupported'; reason: string })

const MAX_REF_DEPTH = 8

/** Follows local `#/$defs/Name` references only; anything else is not followed. */
function resolve(node: unknown, root: Json, depth = 0): Json | null {
  if (!isObject(node) || depth > MAX_REF_DEPTH) return null
  const ref = str(node['$ref'])
  if (ref === undefined) return node
  const match = /^#\/\$defs\/([A-Za-z0-9_]+)$/.exec(ref)
  const defs = root['$defs']
  const target = match?.[1] !== undefined && isObject(defs) ? defs[match[1]] : undefined
  const resolved = resolve(target, root, depth + 1)
  // Keywords next to a $ref (a field's own default or description) win over the definition's.
  const { $ref: _ignored, ...own } = node
  void _ignored
  return resolved === null ? null : { ...resolved, ...own }
}

function enumOptions(node: Json): readonly string[] | null {
  const values = node['enum']
  return Array.isArray(values) && values.length > 0 && values.every((v) => typeof v === 'string')
    ? values
    : null
}

function bounds(node: Json): NumberBounds {
  return {
    min: num(node['minimum']),
    max: num(node['maximum']),
    exclusiveMin: num(node['exclusiveMinimum']),
    exclusiveMax: num(node['exclusiveMaximum']),
  }
}

function tiersOf(node: Json, root: Json): TierColumns | null {
  const props = node['properties']
  if (!isObject(props)) return null
  const list = resolve(props['tiers'], root)
  if (list === null || list['type'] !== 'array') return null
  const row = resolve(list['items'], root)
  const rowProps = row?.['properties']
  if (!isObject(rowProps)) return null
  let count: { name: string; node: Json } | null = null
  let level: { name: string; options: readonly string[] } | null = null
  for (const [name, raw] of Object.entries(rowProps)) {
    const prop = resolve(raw, root)
    if (prop === null) return null
    const options = enumOptions(prop)
    if (prop['type'] === 'integer' && count === null) count = { name, node: prop }
    else if (options !== null && level === null) level = { name, options }
    else return null
  }
  if (count === null || level === null) return null
  return {
    countName: count.name,
    count: bounds(count.node),
    levelName: level.name,
    levels: level.options,
    minRows: num(list['minItems']) ?? 0,
    maxRows: num(list['maxItems']) ?? 100,
  }
}

/** "min_distinct_paths" -> "Min distinct paths". Not the schema title: a field that points at a shared definition would otherwise take the definition's name. */
function labelFor(name: string): string {
  const words = name.replaceAll('_', ' ').trim()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function fieldFor(name: string, raw: unknown, root: Json): ParamField {
  const node = resolve(raw, root)
  const label = labelFor(name)
  const base = { name, label, description: node ? plain(node['description']) : undefined }
  if (node === null) return { ...base, kind: 'unsupported', reason: 'its schema could not be read' }

  const options = enumOptions(node)
  if (options !== null) return { ...base, kind: 'enum', options }
  switch (node['type']) {
    case 'integer':
      return { ...base, kind: 'integer', bounds: bounds(node) }
    case 'number':
      return { ...base, kind: 'number', bounds: bounds(node) }
    case 'boolean':
      return { ...base, kind: 'boolean' }
    case 'array': {
      const item = resolve(node['items'], root)
      const itemOptions = item ? enumOptions(item) : null
      if (itemOptions === null) break
      return {
        ...base,
        kind: 'enumList',
        options: itemOptions,
        minItems: num(node['minItems']) ?? 0,
        maxItems: num(node['maxItems']) ?? itemOptions.length,
      }
    }
    case 'object': {
      const tiers = tiersOf(node, root)
      if (tiers !== null) return { ...base, kind: 'tiers', tiers }
      break
    }
  }
  return { ...base, kind: 'unsupported', reason: 'its type is not editable here' }
}

/** The editable description of a rule's parameters, in the order the schema lists them. */
export function fieldsFromSchema(schema: Json): ParamField[] {
  const props = schema['properties']
  if (!isObject(props)) return []
  return Object.entries(props).map(([name, raw]) => fieldFor(name, raw, schema))
}

/** "10 to 86,400", "above 0 up to 1", "at least 2"; null when the schema sets no limit. */
export function describeBounds(b: NumberBounds): string | null {
  const fmt = (n: number) => new Intl.NumberFormat('en-GB', { maximumFractionDigits: 6 }).format(n)
  const lo =
    b.min !== undefined
      ? fmt(b.min)
      : b.exclusiveMin !== undefined
        ? `above ${fmt(b.exclusiveMin)}`
        : null
  const hi =
    b.max !== undefined
      ? fmt(b.max)
      : b.exclusiveMax !== undefined
        ? `below ${fmt(b.exclusiveMax)}`
        : null
  if (lo !== null && hi !== null) {
    return b.min !== undefined && b.max !== undefined ? `${lo} to ${hi}` : `${lo}, up to ${hi}`
  }
  if (lo !== null) return b.min !== undefined ? `at least ${lo}` : lo
  if (hi !== null) return b.max !== undefined ? `at most ${hi}` : hi
  return null
}
