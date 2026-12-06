import { useId, useState, type FormEvent } from 'react'

import { AUDIT_OUTCOMES } from '../../api/schemas/audit'
import { Button } from '../../components/ui/Button'
import { Field, Select, TextInput } from '../../components/ui/Field'
import {
  EMPTY_FILTERS,
  KNOWN_ACTIONS,
  RANGES,
  formatUtcInput,
  ignoredFields,
  sanitizeFilters,
  type FilterKey,
  type Filters,
} from './filters'

interface AuditFilterBarProps {
  filters: Filters
  active: boolean
  onApply: (filters: Filters) => void
  onClear: () => void
}

const CUSTOM = 'custom'
const OUTCOME_LABEL: Record<string, string> = {
  success: 'Success',
  failure: 'Failure',
  denied: 'Denied',
}

/** Text is applied with the button (or Enter); selects apply at once. Always sanitised first. */
export function AuditFilterBar({ filters, active, onApply, onClear }: AuditFilterBarProps) {
  const id = useId()
  const [draft, setDraft] = useState<Filters>(filters)
  const set = (key: FilterKey, value: string): Filters => {
    const next = { ...draft, [key]: value }
    setDraft(next)
    return next
  }
  const commit = (next: Filters) => {
    onApply(sanitizeFilters((k) => next[k]))
  }
  const bind = (key: FilterKey) => ({
    value: draft[key],
    onChange: (e: { target: { value: string } }) => {
      set(key, e.target.value)
    },
  })
  const rangeValue = draft.range || (draft.from || draft.to ? CUSTOM : '')
  const onRange = (value: string) => {
    if (value === CUSTOM) {
      const from = draft.from || formatUtcInput(Date.now() - 86_400_000)
      commit({ ...draft, range: '', from })
      setDraft({ ...draft, range: '', from })
    } else {
      const next = { ...draft, range: value, from: '', to: '' }
      setDraft(next)
      commit(next)
    }
  }
  const ignored = ignoredFields(draft)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    commit(draft)
  }
  const text = {
    autoComplete: 'off',
    spellCheck: false,
  } as const

  return (
    <form
      role="search"
      aria-label="Filter audit records"
      onSubmit={submit}
      className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
    >
      <Field label="Time range" htmlFor={`${id}-range`}>
        <Select
          id={`${id}-range`}
          value={rangeValue}
          onChange={(e) => {
            onRange(e.target.value)
          }}
        >
          <option value="">Any time</option>
          {Object.entries(RANGES).map(([key, r]) => (
            <option key={key} value={key}>
              {r.label}
            </option>
          ))}
          <option value={CUSTOM}>Custom range (UTC)</option>
        </Select>
      </Field>
      {rangeValue === CUSTOM ? (
        <>
          <Field label="From (UTC)" htmlFor={`${id}-from`}>
            <TextInput id={`${id}-from`} type="datetime-local" {...bind('from')} />
          </Field>
          <Field label="To (UTC)" htmlFor={`${id}-to`}>
            <TextInput id={`${id}-to`} type="datetime-local" {...bind('to')} />
          </Field>
        </>
      ) : null}
      <Field label="Actor" htmlFor={`${id}-actor`} hint="A user ID, or system">
        <TextInput id={`${id}-actor`} maxLength={24} {...text} {...bind('actor_id')} />
      </Field>
      <Field label="Action" htmlFor={`${id}-action`}>
        <TextInput
          id={`${id}-action`}
          list={`${id}-actions`}
          placeholder="rule.params_update"
          maxLength={64}
          {...text}
          {...bind('action')}
        />
        <datalist id={`${id}-actions`}>
          {KNOWN_ACTIONS.map((a) => (
            <option key={a} value={a} />
          ))}
        </datalist>
      </Field>
      <Field label="Outcome" htmlFor={`${id}-outcome`}>
        <Select
          id={`${id}-outcome`}
          value={draft.outcome}
          onChange={(e) => {
            commit(set('outcome', e.target.value))
          }}
        >
          <option value="">Any outcome</option>
          {AUDIT_OUTCOMES.map((o) => (
            <option key={o} value={o}>
              {OUTCOME_LABEL[o]}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Target type" htmlFor={`${id}-ttype`}>
        <TextInput
          id={`${id}-ttype`}
          placeholder="detection_rule"
          maxLength={32}
          {...text}
          {...bind('target_type')}
        />
      </Field>
      <Field label="Target ID" htmlFor={`${id}-tid`}>
        <TextInput id={`${id}-tid`} maxLength={64} {...text} {...bind('target_id')} />
      </Field>
      <Field label="IP address" htmlFor={`${id}-ip`}>
        <TextInput
          id={`${id}-ip`}
          placeholder="203.0.113.9"
          maxLength={45}
          {...text}
          {...bind('ip')}
        />
      </Field>
      <Field label="Request ID" htmlFor={`${id}-req`}>
        <TextInput id={`${id}-req`} maxLength={64} {...text} {...bind('request_id')} />
      </Field>
      <div className="flex items-end gap-2">
        <Button type="submit">Search</Button>
        <Button
          variant="secondary"
          onClick={() => {
            setDraft(EMPTY_FILTERS)
            onClear()
          }}
          disabled={!active && JSON.stringify(draft) === JSON.stringify(EMPTY_FILTERS)}
        >
          Clear filters
        </Button>
      </div>
      {ignored.length > 0 ? (
        <p role="status" className="text-sm text-coral-ink sm:col-span-2 lg:col-span-4">
          Not applied, because the value is not valid: {ignored.join(', ')}.
        </p>
      ) : null}
    </form>
  )
}
