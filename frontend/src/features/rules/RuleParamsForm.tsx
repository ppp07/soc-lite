import { Plus, Trash2 } from 'lucide-react'
import { useId, useMemo, useState, type ReactNode } from 'react'

import type { Rule } from '../../api/schemas/rules'
import { Button } from '../../components/ui/Button'
import { Select, TextInput } from '../../components/ui/Field'
import { formatSeconds } from '../../lib/format'
import {
  asText,
  changedParams,
  toDraft,
  validateDraft,
  type Draft,
  type TierDraft,
} from './paramForm'
import { describeBounds, fieldsFromSchema, type ParamField } from './paramSchema'

const cap = (text: string): string => text.charAt(0).toUpperCase() + text.slice(1)
export const SEVERITY_LABEL = (value: string): string => cap(value)

interface RuleParamsFormProps {
  rule: Rule
  saving: boolean
  /** Called with only the parameters that changed. */
  onSave: (params: Record<string, unknown>) => void
}

/** What a field accepts and what it is by default, from the schema and `default_params`. */
function hintFor(field: ParamField, rule: Rule): string {
  const parts: string[] = []
  if (field.kind === 'integer' || field.kind === 'number') {
    const range = describeBounds(field.bounds)
    if (range) parts.push(`Allowed: ${range}.`)
  }
  const def = rule.default_params[field.name]
  if (typeof def === 'number') {
    parts.push(
      `Default: ${def}${field.name.endsWith('_seconds') ? ` (${formatSeconds(def)})` : ''}.`,
    )
  } else if (typeof def === 'boolean') {
    parts.push(`Default: ${def ? 'on' : 'off'}.`)
  } else if (typeof def === 'string') {
    parts.push(`Default: ${SEVERITY_LABEL(def)}.`)
  }
  return parts.join(' ')
}

/**
 * The settings form of one rule, generated from `params_schema`: which fields exist, their kind,
 * their limits and their allowed values all come from the backend. Validation here only saves a
 * round trip; the server decides, and its answer is shown when it refuses.
 */
export function RuleParamsForm({ rule, saving, onSave }: RuleParamsFormProps) {
  const id = useId()
  const fields = useMemo(() => fieldsFromSchema(rule.params_schema), [rule.params_schema])
  const [draft, setDraft] = useState<Draft>(() => toDraft(fields, rule.params))
  const [showErrors, setShowErrors] = useState(false)

  const errors = useMemo(() => validateDraft(fields, draft), [fields, draft])
  const hasErrors = Object.keys(errors).length > 0
  const changes = useMemo(
    () => (hasErrors ? null : changedParams(fields, draft, rule.params)),
    [fields, draft, rule.params, hasErrors],
  )
  const baseDraft = useMemo(() => toDraft(fields, rule.params), [fields, rule.params])
  const defaultDraft = useMemo(
    () => toDraft(fields, rule.default_params),
    [fields, rule.default_params],
  )
  const same = (a: Draft, b: Draft) => JSON.stringify(a) === JSON.stringify(b)
  const pristine = same(draft, baseDraft)
  const atDefaults = same(draft, defaultDraft)
  const dirty = !pristine && (changes === null || Object.keys(changes).length > 0)
  const set = (name: string, value: Draft[string]) => {
    setDraft({ ...draft, [name]: value })
  }
  const shown = (key: string): string | undefined => (showErrors ? errors[key] : undefined)

  const submit = (event: { preventDefault: () => void }) => {
    event.preventDefault()
    if (hasErrors) {
      setShowErrors(true)
      return
    }
    if (changes && Object.keys(changes).length > 0) onSave(changes)
  }

  return (
    <form
      onSubmit={submit}
      noValidate
      aria-label={`Settings for ${rule.name}`}
      className="space-y-4"
    >
      {fields.map((field) => (
        <FieldEditor
          key={field.name}
          idPrefix={id}
          field={field}
          rule={rule}
          draft={draft}
          hint={hintFor(field, rule)}
          error={(key) => shown(key)}
          set={set}
        />
      ))}
      {showErrors && hasErrors ? (
        <p role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
          Fix the highlighted settings before saving.
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" loading={saving} disabled={!dirty}>
          Save settings
        </Button>
        <Button
          variant="secondary"
          disabled={saving || pristine}
          onClick={() => {
            setDraft(baseDraft)
            setShowErrors(false)
          }}
        >
          Discard changes
        </Button>
        <Button
          variant="ghost"
          disabled={saving || atDefaults}
          onClick={() => {
            setDraft(defaultDraft)
          }}
        >
          Restore defaults
        </Button>
      </div>
      <p className="text-xs text-text-subtle">
        Restore defaults only fills in the form: nothing changes until you save. Every saved change
        is recorded in the audit log.
      </p>
    </form>
  )
}

interface FieldEditorProps {
  idPrefix: string
  field: ParamField
  rule: Rule
  draft: Draft
  hint: string
  error: (key: string) => string | undefined
  set: (name: string, value: Draft[string]) => void
}

function Shell({
  id,
  label,
  hint,
  description,
  error,
  children,
}: {
  id: string
  label: string
  hint?: string
  description?: string | undefined
  error?: string | undefined
  children: ReactNode
}) {
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-sm font-medium text-text">
        {label}
      </label>
      {children}
      {description ? <p className="mt-1 text-xs text-text-muted">{description}</p> : null}
      {hint ? (
        <p id={`${id}-hint`} className="mt-1 text-xs text-text-subtle">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={`${id}-error`} className="mt-1 text-sm text-coral-ink">
          {error}
        </p>
      ) : null}
    </div>
  )
}

const describedBy = (id: string, hint: string, error?: string) =>
  [hint ? `${id}-hint` : '', error ? `${id}-error` : ''].filter(Boolean).join(' ') || undefined

function FieldEditor({ idPrefix, field, rule, draft, hint, error, set }: FieldEditorProps) {
  const id = `${idPrefix}-${field.name}`
  const err = error(field.name)
  const value = draft[field.name]

  switch (field.kind) {
    case 'integer':
    case 'number': {
      const text = asText(value)
      const seconds =
        field.name.endsWith('_seconds') && /^\d+$/.test(text.trim())
          ? ` Equals ${formatSeconds(Number(text))}.`
          : ''
      return (
        <Shell
          id={id}
          label={field.label}
          hint={hint + seconds}
          description={field.description}
          error={err}
        >
          <TextInput
            id={id}
            value={text}
            inputMode={field.kind === 'integer' ? 'numeric' : 'decimal'}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={err ? true : undefined}
            aria-describedby={describedBy(id, hint + seconds, err)}
            className="max-w-48"
            onChange={(e) => {
              set(field.name, e.target.value)
            }}
          />
        </Shell>
      )
    }
    case 'enum':
      return (
        <Shell id={id} label={field.label} hint={hint} description={field.description} error={err}>
          <Select
            id={id}
            value={asText(value)}
            aria-invalid={err ? true : undefined}
            aria-describedby={describedBy(id, hint, err)}
            className="max-w-48"
            onChange={(e) => {
              set(field.name, e.target.value)
            }}
          >
            {field.options.map((o) => (
              <option key={o} value={o}>
                {SEVERITY_LABEL(o)}
              </option>
            ))}
          </Select>
        </Shell>
      )
    case 'boolean':
      return (
        <div>
          <label className="flex items-start gap-2 text-sm font-medium text-text">
            <input
              type="checkbox"
              className="mt-0.5 size-5 accent-accent"
              checked={value === true}
              aria-describedby={field.description ? `${id}-description` : undefined}
              onChange={(e) => {
                set(field.name, e.target.checked)
              }}
            />
            {field.label}
          </label>
          {field.description ? (
            <p id={`${id}-description`} className="mt-1 ml-7 text-xs text-text-muted">
              {field.description}
            </p>
          ) : null}
          {hint ? <p className="mt-1 ml-7 text-xs text-text-subtle">{hint}</p> : null}
        </div>
      )
    case 'enumList': {
      const chosen = Array.isArray(value) ? (value as readonly string[]) : []
      return (
        <fieldset aria-describedby={err ? `${id}-error` : undefined}>
          <legend className="mb-1 text-sm font-medium text-text">{field.label}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {field.options.map((o) => (
              <label key={o} className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  className="size-5 accent-accent"
                  checked={chosen.includes(o)}
                  onChange={(e) => {
                    set(
                      field.name,
                      e.target.checked
                        ? field.options.filter((x) => x === o || chosen.includes(x))
                        : chosen.filter((x) => x !== o),
                    )
                  }}
                />
                <span className="type-data">{o.replaceAll('_', ' ')}</span>
              </label>
            ))}
          </div>
          {field.description ? (
            <p className="mt-1 text-xs text-text-muted">{field.description}</p>
          ) : null}
          <p className="mt-1 text-xs text-text-subtle">
            Choose{' '}
            {field.minItems === field.maxItems
              ? field.minItems
              : `${field.minItems} to ${field.maxItems}`}
            .
          </p>
          {err ? (
            <p id={`${id}-error`} className="mt-1 text-sm text-coral-ink">
              {err}
            </p>
          ) : null}
        </fieldset>
      )
    }
    case 'tiers':
      return <TiersEditor id={id} field={field} rule={rule} draft={draft} error={error} set={set} />
    case 'unsupported':
      return (
        <div className="rounded-md bg-surface-sunken p-3 text-sm">
          <p className="font-medium text-text">{field.label}</p>
          <p className="mt-1 text-text-muted">
            This setting cannot be edited here because {field.reason}. It keeps its current value:
          </p>
          <pre className="mt-1 type-data whitespace-pre-wrap">
            {JSON.stringify(rule.params[field.name], null, 2)}
          </pre>
        </div>
      )
  }
}

function TiersEditor({
  id,
  field,
  draft,
  error,
  set,
}: Omit<FieldEditorProps, 'idPrefix' | 'hint'> & {
  id: string
  field: Extract<ParamField, { kind: 'tiers' }>
}) {
  const t = field.tiers
  const rows = (Array.isArray(draft[field.name]) ? draft[field.name] : []) as readonly TierDraft[]
  const setRow = (i: number, patch: Partial<TierDraft>) => {
    set(
      field.name,
      rows.map((r, j) => (j === i ? { ...r, ...patch } : r)),
    )
  }
  const range = describeBounds(t.count)
  const top = error(field.name)
  return (
    <fieldset aria-describedby={top ? `${id}-error` : undefined}>
      <legend className="mb-1 text-sm font-medium text-text">{field.label}</legend>
      {field.description ? (
        <p className="mb-2 text-xs text-text-muted">{field.description}</p>
      ) : null}
      <ul className="space-y-2">
        {rows.map((row, i) => {
          const rowError = error(`${field.name}.${i}`)
          const rowId = `${id}-${i}`
          return (
            <li key={i}>
              <div className="flex flex-wrap items-end gap-2">
                <div>
                  <label htmlFor={`${rowId}-count`} className="mb-1 block text-xs text-text-subtle">
                    Level {i + 1}: at least this many
                  </label>
                  <TextInput
                    id={`${rowId}-count`}
                    value={row.count}
                    inputMode="numeric"
                    autoComplete="off"
                    aria-invalid={rowError ? true : undefined}
                    aria-describedby={rowError ? `${rowId}-error` : undefined}
                    className="w-32"
                    onChange={(e) => {
                      setRow(i, { count: e.target.value })
                    }}
                  />
                </div>
                <div>
                  <label htmlFor={`${rowId}-level`} className="mb-1 block text-xs text-text-subtle">
                    Level {i + 1} severity
                  </label>
                  <Select
                    id={`${rowId}-level`}
                    value={row.level}
                    className="w-36"
                    onChange={(e) => {
                      setRow(i, { level: e.target.value })
                    }}
                  >
                    {t.levels.map((o) => (
                      <option key={o} value={o}>
                        {SEVERITY_LABEL(o)}
                      </option>
                    ))}
                  </Select>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={rows.length <= t.minRows}
                  aria-label={`Remove level ${i + 1}`}
                  leadingIcon={<Trash2 className="size-4" aria-hidden="true" />}
                  onClick={() => {
                    set(
                      field.name,
                      rows.filter((_, j) => j !== i),
                    )
                  }}
                >
                  Remove
                </Button>
              </div>
              {rowError ? (
                <p id={`${rowId}-error`} className="mt-1 text-sm text-coral-ink">
                  {rowError}
                </p>
              ) : null}
            </li>
          )
        })}
      </ul>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <Button
          variant="secondary"
          size="sm"
          disabled={rows.length >= t.maxRows}
          leadingIcon={<Plus className="size-4" aria-hidden="true" />}
          onClick={() => {
            const last = rows.at(-1)
            const nextLevel =
              t.levels[Math.min(t.levels.indexOf(last?.level ?? '') + 1, t.levels.length - 1)]
            set(field.name, [
              ...rows,
              {
                count: String((Number(last?.count) || 0) + 1),
                level: nextLevel ?? t.levels[0] ?? '',
              },
            ])
          }}
        >
          Add level
        </Button>
        <span className="text-xs text-text-subtle">
          {t.minRows} to {t.maxRows} levels{range ? `; count ${range}` : ''}.
        </span>
      </div>
      {top ? (
        <p id={`${id}-error`} className="mt-1 text-sm text-coral-ink">
          {top}
        </p>
      ) : null}
    </fieldset>
  )
}
