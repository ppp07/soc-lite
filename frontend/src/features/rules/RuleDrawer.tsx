import { TriangleAlert, X } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'

import { describeError } from '../../api/errors'
import type { Rule } from '../../api/schemas/rules'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { formatSeconds, formatUtcLongDateTime } from '../../lib/format'
import { useAuth } from '../auth/useAuth'
import { MitreBadges } from './MitreBadges'
import { RuleParamsForm } from './RuleParamsForm'
import { describeBounds, fieldsFromSchema, type ParamField } from './paramSchema'
import { isProvisional, PROVISIONAL_SUMMARY, PROVISIONAL_WARNING } from './provisional'
import { useUpdateRule } from './queries'
import { severitiesOf } from './summary'

interface RuleDrawerProps {
  rule: Rule
  onClose: () => void
}

/** Native modal <dialog>, like the event drawer: focus trap, inert page, Escape. */
export function RuleDrawer({ rule, onClose }: RuleDrawerProps) {
  const dialogRef = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const opener = document.activeElement
    if (!dialog.open) dialog.showModal()
    return () => {
      if (dialog.open) dialog.close()
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
    }
  }, [])

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const onClick = (event: MouseEvent) => {
      if (event.target === dialog) onClose()
    }
    dialog.addEventListener('click', onClick)
    return () => {
      dialog.removeEventListener('click', onClick)
    }
  }, [onClose])

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="rule-drawer-title"
      onClose={onClose}
      className="mr-0 ml-auto h-dvh max-h-none w-full max-w-2xl overflow-hidden border-l border-border bg-surface p-0 text-text backdrop:bg-overlay"
    >
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between gap-3 border-b border-border px-card py-3">
          <div className="min-w-0">
            <h2 id="rule-drawer-title" className="text-lg [overflow-wrap:anywhere]">
              {rule.name}
            </h2>
            <p className="type-data text-text-subtle">{rule.key}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close rule details"
            className="grid size-10 shrink-0 place-items-center rounded-md text-text-muted hover:bg-surface-sunken hover:text-text"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto overscroll-contain px-card py-4">
          <Details rule={rule} />
        </div>
      </div>
    </dialog>
  )
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="space-y-2">
      <h3 id={id} className="text-base">
        {title}
      </h3>
      {children}
    </section>
  )
}

function Details({ rule }: { rule: Rule }) {
  const { isAdmin } = useAuth()
  const save = useUpdateRule(rule.key)
  const [confirmDisable, setConfirmDisable] = useState(false)
  const severities = severitiesOf(rule)
  const fields = fieldsFromSchema(rule.params_schema)

  const setEnabled = (enabled: boolean) => {
    setConfirmDisable(false)
    save.mutate({ enabled })
  }

  return (
    <div className="space-y-6">
      <p className="text-text-muted">{rule.description}</p>

      {isProvisional(rule) ? (
        <div role="note" className="flex gap-3 rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
          <TriangleAlert className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
          <div>
            <p className="font-medium">{PROVISIONAL_SUMMARY}</p>
            <p>{PROVISIONAL_WARNING}</p>
          </div>
        </div>
      ) : null}

      <Section id="rule-state-title" title="State">
        <div className="flex flex-wrap items-center gap-3">
          <Badge tone={rule.enabled ? 'ok' : 'neutral'}>
            {rule.enabled ? 'Enabled' : 'Disabled'}
          </Badge>
          {isAdmin ? (
            rule.enabled ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={save.isPending || confirmDisable}
                onClick={() => {
                  setConfirmDisable(true)
                }}
              >
                Disable rule
              </Button>
            ) : (
              <Button
                size="sm"
                loading={save.isPending}
                onClick={() => {
                  setEnabled(true)
                }}
              >
                Enable rule
              </Button>
            )
          ) : null}
        </div>
        {confirmDisable ? (
          <div
            role="alertdialog"
            aria-label="Confirm disabling"
            className="rounded-md bg-surface-sunken p-3 text-sm"
          >
            <p>
              Disable <strong>{rule.name}</strong>? No alerts will be raised for this behaviour
              until it is enabled again. The change is recorded in the audit log.
            </p>
            <div className="mt-2 flex gap-2">
              <Button
                size="sm"
                loading={save.isPending}
                onClick={() => {
                  setEnabled(false)
                }}
              >
                Disable {rule.name}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setConfirmDisable(false)
                }}
              >
                Keep enabled
              </Button>
            </div>
          </div>
        ) : null}
        {!isAdmin ? (
          <p className="text-sm text-text-subtle">Only administrators can change rules.</p>
        ) : null}
        <p className="text-sm text-text-subtle">
          {rule.updated_at
            ? `Last changed ${formatUtcLongDateTime(rule.updated_at)} UTC.`
            : 'Using the built-in settings; never changed.'}
        </p>
      </Section>

      <Section id="rule-detection-title" title="Detection">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[9rem_1fr]">
          <dt className="text-text-subtle">Severity</dt>
          <dd className="flex flex-wrap gap-1.5">
            {severities.length === 0 ? (
              <span>—</span>
            ) : (
              severities.map((s) => <SeverityBadge key={s} severity={s} />)
            )}
          </dd>
          <dt className="text-text-subtle">Looks back</dt>
          <dd>{formatSeconds(rule.lookback_seconds)}</dd>
          <dt className="text-text-subtle">MITRE ATT&amp;CK</dt>
          <dd>
            <MitreBadges rule={rule} />
            <p className="mt-1 text-xs text-text-subtle">ATT&amp;CK {rule.attack_version}</p>
          </dd>
        </dl>
      </Section>

      <Section id="rule-params-title" title="Parameters">
        {isAdmin ? (
          <RuleParamsForm
            // A fresh form after every save, from what the server now holds.
            key={`${rule.key}:${rule.updated_at ?? 'default'}`}
            rule={rule}
            saving={save.isPending}
            onSave={(params) => {
              save.mutate({ params })
            }}
          />
        ) : (
          <ReadOnlyParams rule={rule} fields={fields} />
        )}
      </Section>

      <SaveFeedback mutation={save} />
    </div>
  )
}

function SaveFeedback({ mutation }: { mutation: ReturnType<typeof useUpdateRule> }) {
  if (mutation.isError) {
    const info = describeError(mutation.error)
    return (
      <div role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
        <p>
          <strong>Not saved.</strong> {info.title}. {info.message}
        </p>
        <p className="mt-1">Nothing was changed. Your edits are still in the form.</p>
        {info.requestId ? <p className="mt-1 type-data">Request {info.requestId}</p> : null}
      </div>
    )
  }
  if (mutation.isSuccess) {
    const change = mutation.variables
    const what =
      change.enabled !== undefined
        ? change.enabled
          ? 'Rule enabled.'
          : 'Rule disabled.'
        : 'Settings saved.'
    return (
      <p role="status" className="text-sm text-status-ok-ink">
        {what} Recorded in the audit log.
      </p>
    )
  }
  return <p role="status" className="sr-only" />
}

function formatValue(field: ParamField, value: unknown): ReactNode {
  switch (field.kind) {
    case 'boolean':
      return value === true ? 'On' : 'Off'
    case 'integer':
    case 'number':
      return typeof value === 'number'
        ? field.name.endsWith('_seconds')
          ? `${value} (${formatSeconds(value)})`
          : String(value)
        : '—'
    case 'enum':
      return typeof value === 'string' ? value : '—'
    case 'enumList':
      return Array.isArray(value) ? value.join(', ') : '—'
    case 'tiers': {
      const rows =
        typeof value === 'object' &&
        value !== null &&
        'tiers' in value &&
        Array.isArray(value.tiers)
          ? (value.tiers as Record<string, unknown>[])
          : []
      return (
        <ol className="space-y-0.5">
          {rows.map((r, i) => (
            <li key={i}>
              {String(r[field.tiers.countName])} or more: {String(r[field.tiers.levelName])}
            </li>
          ))}
        </ol>
      )
    }
    case 'unsupported':
      return <span className="type-data">{JSON.stringify(value)}</span>
  }
}

function boundsText(field: ParamField): string | null {
  if (field.kind === 'integer' || field.kind === 'number') return describeBounds(field.bounds)
  if (field.kind === 'tiers') {
    const range = describeBounds(field.tiers.count)
    return `${field.tiers.minRows} to ${field.tiers.maxRows} levels${range ? `; count ${range}` : ''}`
  }
  if (field.kind === 'enumList')
    return `${field.minItems} to ${field.maxItems} of ${field.options.join(', ')}`
  return null
}

function ReadOnlyParams({ rule, fields }: { rule: Rule; fields: ParamField[] }) {
  return (
    <dl className="space-y-3 text-sm">
      {fields.map((f) => {
        const limit = boundsText(f)
        return (
          <div key={f.name} className="grid gap-0.5 sm:grid-cols-[12rem_1fr] sm:gap-3">
            <dt className="text-text-subtle">{f.label}</dt>
            <dd>
              {formatValue(f, rule.params[f.name])}
              {limit ? (
                <span className="block text-xs text-text-subtle">Allowed: {limit}</span>
              ) : null}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
