import { useId, useState, type FormEvent } from 'react'

import { Button } from '../../components/ui/Button'
import { Field, Select, TextInput } from '../../components/ui/Field'
import {
  COMMON_METHODS,
  EMPTY_FILTERS,
  RANGES,
  STATUS_CLASSES,
  formatUtcInput,
  ignoredFields,
  sanitizeFilters,
  type FilterKey,
  type Filters,
} from './filters'

interface EventFilterBarProps {
  /** The filters in the URL. The form starts from them; the page re-keys it when they change. */
  filters: Filters
  active: boolean
  onApply: (filters: Filters) => void
  onClear: () => void
}

const CUSTOM = 'custom'

/**
 * Text fields are applied together with "Apply filters" (or Enter), so each keystroke is not a
 * request; selects apply at once, together with whatever has been typed. What the form holds is
 * only ever offered to the page after `sanitizeFilters`, the same check the URL goes through.
 */
export function EventFilterBar({ filters, active, onApply, onClear }: EventFilterBarProps) {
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

  return (
    <form
      role="search"
      aria-label="Filter events"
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
      <Field label="Application" htmlFor={`${id}-app`}>
        <TextInput
          id={`${id}-app`}
          placeholder="nginx"
          maxLength={64}
          autoComplete="off"
          spellCheck={false}
          {...bind('source_app')}
        />
      </Field>
      <Field label="Source IP" htmlFor={`${id}-ip`}>
        <TextInput
          id={`${id}-ip`}
          placeholder="203.0.113.9"
          maxLength={45}
          autoComplete="off"
          spellCheck={false}
          {...bind('source_ip')}
        />
      </Field>
      <Field label="Method" htmlFor={`${id}-method`}>
        <TextInput
          id={`${id}-method`}
          list={`${id}-methods`}
          placeholder="GET"
          maxLength={32}
          autoComplete="off"
          spellCheck={false}
          {...bind('method')}
        />
        <datalist id={`${id}-methods`}>
          {COMMON_METHODS.map((m) => (
            <option key={m} value={m} />
          ))}
        </datalist>
      </Field>
      <Field label="Status code" htmlFor={`${id}-status`}>
        <TextInput
          id={`${id}-status`}
          inputMode="numeric"
          placeholder="404"
          maxLength={3}
          autoComplete="off"
          {...bind('status')}
        />
      </Field>
      <Field label="Status class" htmlFor={`${id}-class`}>
        <Select
          id={`${id}-class`}
          value={draft.class}
          onChange={(e) => {
            commit(set('class', e.target.value))
          }}
        >
          <option value="">Any class</option>
          {STATUS_CLASSES.map((c) => (
            <option key={c} value={c}>
              {c}xx
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Path" htmlFor={`${id}-path`} hint="Exact match">
        <TextInput
          id={`${id}-path`}
          placeholder="/admin"
          maxLength={2048}
          autoComplete="off"
          spellCheck={false}
          {...bind('path')}
        />
      </Field>
      <Field label="Path prefix" htmlFor={`${id}-prefix`} hint="Starts with; not a pattern">
        <TextInput
          id={`${id}-prefix`}
          placeholder="/wp-"
          maxLength={2048}
          autoComplete="off"
          spellCheck={false}
          {...bind('prefix')}
        />
      </Field>
      <Field label="Host" htmlFor={`${id}-host`} hint="Web host name">
        <TextInput
          id={`${id}-host`}
          placeholder="shop.example.com"
          maxLength={255}
          autoComplete="off"
          spellCheck={false}
          {...bind('host')}
        />
      </Field>
      <Field label="Username" htmlFor={`${id}-user`}>
        <TextInput
          id={`${id}-user`}
          maxLength={128}
          autoComplete="off"
          spellCheck={false}
          {...bind('username')}
        />
      </Field>
      <div className="flex items-end gap-2">
        <Button type="submit">Apply filters</Button>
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
