import { useId } from 'react'

import { Button } from '../../components/ui/Button'
import { Field, Select, TextInput } from '../../components/ui/Field'
import { STATUS_LABEL, type Status } from '../../components/ui/status'
import { SEVERITY_META } from '../../theme/severity'
import { useAssignableUsers } from './queries'
import { SEVERITY_OPTIONS } from './meta'
import type { FilterKey, Filters } from './useListFilters'

interface FilterBarProps {
  label: string
  filters: Filters
  statuses: readonly Status[]
  active: boolean
  onChange: (key: FilterKey, value: string) => void
  onClear: () => void
}

export function FilterBar({ label, filters, statuses, active, onChange, onClear }: FilterBarProps) {
  const id = useId()
  const assignable = useAssignableUsers()
  const bind = (key: FilterKey) => ({
    value: filters[key],
    onChange: (e: { target: { value: string } }) => {
      onChange(key, e.target.value)
    },
  })
  return (
    <form
      role="search"
      aria-label={label}
      onSubmit={(e) => {
        e.preventDefault()
      }}
      className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
    >
      <Field label="Status" htmlFor={`${id}-status`}>
        <Select id={`${id}-status`} {...bind('status')}>
          <option value="">Any status</option>
          {statuses.map((s) => (
            <option key={s} value={s}>
              {STATUS_LABEL[s]}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Severity" htmlFor={`${id}-sev`}>
        <Select id={`${id}-sev`} {...bind('severity')}>
          <option value="">Any severity</option>
          {SEVERITY_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_META[s].label}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Assignee" htmlFor={`${id}-assignee`}>
        <Select id={`${id}-assignee`} {...bind('assignee')}>
          <option value="">Anyone</option>
          <option value="unassigned">Unassigned</option>
          {(assignable.data?.items ?? []).map((u) => (
            <option key={u.id} value={u.id}>
              {u.username}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="From (UTC)" htmlFor={`${id}-from`}>
        <TextInput id={`${id}-from`} type="date" max={filters.to || undefined} {...bind('from')} />
      </Field>
      <Field label="To (UTC)" htmlFor={`${id}-to`}>
        <TextInput id={`${id}-to`} type="date" min={filters.from || undefined} {...bind('to')} />
      </Field>
      <div className="flex items-end">
        <Button variant="secondary" onClick={onClear} disabled={!active}>
          Clear filters
        </Button>
      </div>
    </form>
  )
}
