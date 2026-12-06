import { X } from 'lucide-react'
import { useId, useRef, useState, type FormEvent, type ReactNode } from 'react'

import { describeError, isApiError } from '../../api/errors'
import type { ApiKeyCreated, ApiKeyPublic, SourceDetail } from '../../api/schemas/sources'
import { issueKey, rotateKey } from '../../api/sources'
import { ErrorState } from '../../components/ui/ErrorState'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Field, TextInput } from '../../components/ui/Field'
import { Skeleton } from '../../components/ui/Skeleton'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { useModalDialog } from '../../components/useModalDialog'
import { formatNumber, formatUtcLongDateTime } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { useAuth } from '../auth/useAuth'
import { KIND_LABEL } from './labels'
import { AllowedApps, StatusBadge } from './SourcesTable'
import { useInvalidateSources, useRevokeKey, useSource, useUpdateSource } from './queries'
import {
  appsProblem,
  KEY_NAME,
  MAX_DESCRIPTION,
  MAX_GRACE_HOURS,
  parseApps,
  sameList,
} from './validation'

interface SourceDrawerProps {
  id: string
  onClose: () => void
  /** A key was issued: hand its value to the page's one-time key holder. Never stored here. */
  onKeyIssued: (sourceName: string, created: ApiKeyCreated, returnFocus: HTMLElement | null) => void
}

export function SourceDrawer({ id, onClose, onKeyIssued }: SourceDrawerProps) {
  const ref = useModalDialog(onClose)
  const query = useSource(id)
  return (
    <dialog
      ref={ref}
      aria-labelledby="source-drawer-title"
      className="mr-0 ml-auto h-dvh max-h-none w-full max-w-3xl overflow-hidden border-l border-border bg-surface p-0 text-text backdrop:bg-overlay"
    >
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between gap-3 border-b border-border px-card py-3">
          <div className="min-w-0">
            <h2 id="source-drawer-title" className="text-lg [overflow-wrap:anywhere]">
              {query.data ? visibleText(query.data.name) : 'Source'}
            </h2>
            {query.data ? (
              <p className="text-sm text-text-subtle">{KIND_LABEL[query.data.kind]}</p>
            ) : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close source details"
            className="grid size-10 shrink-0 place-items-center rounded-md text-text-muted hover:bg-surface-sunken hover:text-text"
          >
            <X className="size-5" aria-hidden="true" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto overscroll-contain px-card py-4">
          {query.isPending ? (
            <div role="status">
              <span className="sr-only">Loading source…</span>
              <Skeleton className="h-40 w-full" />
            </div>
          ) : query.data === undefined ? (
            isApiError(query.error) && query.error.status === 404 ? (
              <p className="rounded-md bg-surface-sunken p-4 text-text-muted">
                This source no longer exists.
              </p>
            ) : (
              <ErrorState
                title={describeError(query.error).title}
                message={describeError(query.error).message}
                requestId={describeError(query.error).requestId}
                retrying={query.isFetching}
                onRetry={() => {
                  void query.refetch()
                }}
              />
            )
          ) : (
            <Details source={query.data} onKeyIssued={onKeyIssued} />
          )}
        </div>
      </div>
    </dialog>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={id} className="space-y-2">
      <h3 id={id} className="text-base">
        {title}
      </h3>
      {children}
    </section>
  )
}

function Fail({ prefix, error }: { prefix: string; error: unknown }) {
  const info = describeError(error)
  return (
    <p role="alert" className="rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
      <strong>{prefix}</strong> {info.title}. {info.message}
    </p>
  )
}

const when = (iso: string | null | undefined) =>
  iso ? (
    <time dateTime={iso}>{formatUtcLongDateTime(iso)} UTC</time>
  ) : (
    <span className="text-text-subtle">Never</span>
  )

function Details({
  source,
  onKeyIssued,
}: {
  source: SourceDetail
  onKeyIssued: SourceDrawerProps['onKeyIssued']
}) {
  const { isAdmin } = useAuth()
  const update = useUpdateSource(source.id)
  const [confirmDisable, setConfirmDisable] = useState(false)
  const setStatus = (status: 'active' | 'disabled') => {
    setConfirmDisable(false)
    update.mutate({ status })
  }
  const s = source.stats
  return (
    <div className="space-y-6">
      {source.description ? (
        <p className="[overflow-wrap:anywhere] text-text-muted">
          {visibleText(source.description)}
        </p>
      ) : null}

      <Section title="State">
        <div className="flex flex-wrap items-center gap-3">
          <StatusBadge status={source.status} />
          {isAdmin ? (
            source.status === 'active' ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={update.isPending || confirmDisable}
                onClick={() => {
                  setConfirmDisable(true)
                }}
              >
                Disable source
              </Button>
            ) : (
              <Button
                size="sm"
                loading={update.isPending}
                onClick={() => {
                  setStatus('active')
                }}
              >
                Enable source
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
              Disable <strong>{visibleText(source.name)}</strong>? It stops being accepted: its keys
              no longer ingest events until it is enabled again.
            </p>
            <div className="mt-2 flex gap-2">
              <Button
                size="sm"
                loading={update.isPending}
                onClick={() => {
                  setStatus('disabled')
                }}
              >
                Disable {visibleText(source.name)}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setConfirmDisable(false)
                }}
              >
                Keep active
              </Button>
            </div>
          </div>
        ) : null}
        {update.isError ? <Fail prefix="Not saved." error={update.error} /> : null}
        {update.isSuccess ? (
          <p role="status" className="text-sm text-status-ok-ink">
            Saved. Recorded in the audit log.
          </p>
        ) : null}
        {!isAdmin ? (
          <p className="text-sm text-text-subtle">Only administrators can change sources.</p>
        ) : null}
      </Section>

      <Section title="Health">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-text-subtle">Last seen</dt>
          <dd>{when(source.last_seen_at)}</dd>
          <dt className="text-text-subtle">Last error</dt>
          <dd>
            {source.last_error ? (
              <>
                <span className="type-data">{visibleText(source.last_error)}</span>
                {source.last_error_at ? <> at {when(source.last_error_at)}</> : null}
              </>
            ) : (
              <span className="text-text-subtle">None</span>
            )}
          </dd>
          <dt className="text-text-subtle">Batches</dt>
          <dd className="type-data">{formatNumber(s.batches)}</dd>
          <dt className="text-text-subtle">Accepted / duplicate</dt>
          <dd className="type-data">
            {formatNumber(s.accepted)} / {formatNumber(s.duplicates)}
          </dd>
          <dt className="text-text-subtle">Rejected / failed</dt>
          <dd className="type-data">
            {formatNumber(s.rejected)} / {formatNumber(s.failed)}
          </dd>
          <dt className="text-text-subtle">Rate limited</dt>
          <dd className="type-data">{formatNumber(s.rate_limited)}</dd>
        </dl>
      </Section>

      <Section title="Allowed applications">
        <AllowedApps apps={source.allowed_apps} />
        <NginxNote apps={source.allowed_apps} />
        {isAdmin ? (
          <EditForm key={`${source.id}:${source.updated_at}`} source={source} update={update} />
        ) : null}
      </Section>

      <Section title="API keys">
        <KeysSection source={source} onKeyIssued={onKeyIssued} />
      </Section>
    </div>
  )
}

/** Makes the nginx requirement visible wherever the allow-list is shown. */
export function NginxNote({ apps }: { apps: readonly string[] }) {
  const hasNginx = apps.includes('nginx')
  const any = apps.length === 0
  return (
    <p className="text-sm text-text-muted">
      {any
        ? 'This source accepts events from any application, including nginx.'
        : hasNginx
          ? 'nginx is allowed, so the nginx collector can ship its access and error logs through this source.'
          : 'nginx is not allowed. The nginx collector sends events with the application name nginx; add it here or the server rejects them and the collector stops.'}
    </p>
  )
}

function EditForm({
  source,
  update,
}: {
  source: SourceDetail
  update: ReturnType<typeof useUpdateSource>
}) {
  const id = useId()
  const [description, setDescription] = useState(source.description)
  const [apps, setApps] = useState(source.allowed_apps.join(', '))
  const [show, setShow] = useState(false)
  const parsed = parseApps(apps)
  const appProblem = appsProblem(apps)
  const descProblem =
    description.trim().length > MAX_DESCRIPTION ? `At most ${MAX_DESCRIPTION} characters.` : null
  const changeDescription = description.trim() !== source.description
  const changeApps = !sameList(parsed.apps, source.allowed_apps)
  const dirty = changeDescription || changeApps

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (appProblem || descProblem) {
      setShow(true)
      return
    }
    update.mutate({
      ...(changeDescription ? { description: description.trim() } : {}),
      ...(changeApps ? { allowed_apps: parsed.apps } : {}),
    })
  }
  const addNginx = () => {
    if (!parsed.apps.includes('nginx')) setApps([...parsed.apps, 'nginx'].join(', '))
  }

  return (
    <form onSubmit={submit} noValidate aria-label={`Edit ${source.name}`} className="space-y-3">
      <Field
        label="Allowed applications"
        htmlFor={`${id}-apps`}
        hint="Separate with commas or spaces. Empty accepts any application."
      >
        <TextInput
          id={`${id}-apps`}
          value={apps}
          onChange={(e) => {
            setApps(e.target.value)
          }}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={show && appProblem ? true : undefined}
        />
        {show && appProblem ? <p className="mt-1 text-sm text-coral-ink">{appProblem}</p> : null}
      </Field>
      <Field label="Description" htmlFor={`${id}-description`}>
        <TextInput
          id={`${id}-description`}
          value={description}
          onChange={(e) => {
            setDescription(e.target.value)
          }}
          autoComplete="off"
        />
        {show && descProblem ? <p className="mt-1 text-sm text-coral-ink">{descProblem}</p> : null}
      </Field>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" loading={update.isPending} disabled={!dirty}>
          Save changes
        </Button>
        <Button variant="secondary" onClick={addNginx} disabled={parsed.apps.includes('nginx')}>
          Add nginx
        </Button>
      </div>
    </form>
  )
}

type KeyAction = { kind: 'revoke' | 'rotate'; key: ApiKeyPublic }

function keyState(key: ApiKeyPublic): ReactNode {
  if (key.revoked) return <Badge>Revoked</Badge>
  if (key.expires_at)
    return <Badge tone="coral">Expires {formatUtcLongDateTime(key.expires_at)} UTC</Badge>
  return <Badge tone="ok">Active</Badge>
}

function KeysSection({
  source,
  onKeyIssued,
}: {
  source: SourceDetail
  onKeyIssued: SourceDrawerProps['onKeyIssued']
}) {
  const { isAdmin } = useAuth()
  const id = useId()
  const invalidate = useInvalidateSources()
  const revoke = useRevokeKey()
  const [name, setName] = useState('')
  const [grace, setGrace] = useState('24')
  const [action, setAction] = useState<KeyAction | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<unknown>(null)
  const [show, setShow] = useState(false)
  const nameRef = useRef<HTMLInputElement>(null)
  const disabled = source.status !== 'active'
  const nameOk = KEY_NAME.test(name.trim())
  const graceNum = /^\d+$/.test(grace.trim()) ? Number(grace) : NaN
  const graceOk = graceNum >= 0 && graceNum <= MAX_GRACE_HOURS

  // Issuing and rotating hand the key straight to the page's one-time holder: it is never put in
  // a React Query mutation, a cache, a URL or storage from here.
  const run = async (make: () => Promise<ApiKeyCreated>) => {
    setBusy(true)
    setFailure(null)
    try {
      const created = await make()
      onKeyIssued(source.name, created, nameRef.current)
      setName('')
      setAction(null)
      setShow(false)
      await invalidate()
    } catch (error) {
      setFailure(error)
    } finally {
      setBusy(false)
    }
  }

  const submitNew = (event: FormEvent) => {
    event.preventDefault()
    if (!nameOk) {
      setShow(true)
      return
    }
    void run(() => issueKey(source.id, name.trim()))
  }

  return (
    <div className="space-y-3">
      {source.keys.length === 0 ? (
        <p className="text-sm text-text-muted">This source has no keys yet.</p>
      ) : (
        <Table caption={`API keys of ${source.name}`} scrollable={false}>
          <THead>
            <Tr>
              <Th>Name</Th>
              <Th>Key</Th>
              <Th>State</Th>
              <Th>Last used (UTC)</Th>
              {isAdmin ? <Th>Actions</Th> : null}
            </Tr>
          </THead>
          <tbody>
            {source.keys.map((k) => (
              <Tr key={k.id}>
                <Td className="[overflow-wrap:anywhere]">{visibleText(k.name)}</Td>
                <Td mono>{visibleText(k.key_prefix)}…</Td>
                <Td>{keyState(k)}</Td>
                <Td className="whitespace-nowrap">{when(k.last_used_at)}</Td>
                {isAdmin ? (
                  <Td className="whitespace-nowrap">
                    {k.revoked ? null : (
                      <div className="flex gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={disabled || busy}
                          aria-label={`Rotate key ${k.name}`}
                          onClick={() => {
                            setAction({ kind: 'rotate', key: k })
                          }}
                        >
                          Rotate
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={busy}
                          aria-label={`Revoke key ${k.name}`}
                          onClick={() => {
                            setAction({ kind: 'revoke', key: k })
                          }}
                        >
                          Revoke
                        </Button>
                      </div>
                    )}
                  </Td>
                ) : null}
              </Tr>
            ))}
          </tbody>
        </Table>
      )}

      {action?.kind === 'revoke' ? (
        <div
          role="alertdialog"
          aria-label="Confirm revoking"
          className="rounded-md bg-surface-sunken p-3 text-sm"
        >
          <p>
            Revoke <strong>{visibleText(action.key.name)}</strong>? Anything using it stops being
            able to send events, immediately. This cannot be undone.
          </p>
          <div className="mt-2 flex gap-2">
            <Button
              size="sm"
              loading={revoke.isPending}
              onClick={() => {
                revoke.mutate(action.key.id, {
                  onSuccess: () => {
                    setAction(null)
                  },
                })
              }}
            >
              Revoke {visibleText(action.key.name)}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setAction(null)
              }}
            >
              Keep key
            </Button>
          </div>
          {revoke.isError ? <Fail prefix="Not revoked." error={revoke.error} /> : null}
        </div>
      ) : null}

      {action?.kind === 'rotate' ? (
        <form
          aria-label="Rotate key"
          className="space-y-2 rounded-md bg-surface-sunken p-3 text-sm"
          onSubmit={(e) => {
            e.preventDefault()
            if (!graceOk) return
            void run(() => rotateKey(source.id, action.key.id, graceNum))
          }}
        >
          <p>
            Issue a replacement for <strong>{visibleText(action.key.name)}</strong>. The old key
            keeps working for a grace period so you can switch over, then expires.
          </p>
          <Field
            label="Grace period (hours)"
            htmlFor={`${id}-grace`}
            hint={`0 to ${MAX_GRACE_HOURS}.`}
          >
            <TextInput
              id={`${id}-grace`}
              value={grace}
              inputMode="numeric"
              className="max-w-32"
              onChange={(e) => {
                setGrace(e.target.value)
              }}
              aria-invalid={graceOk ? undefined : true}
            />
          </Field>
          {!graceOk ? (
            <p className="text-coral-ink">Enter a whole number from 0 to {MAX_GRACE_HOURS}.</p>
          ) : null}
          <div className="flex gap-2">
            <Button type="submit" size="sm" loading={busy} disabled={!graceOk}>
              Issue replacement key
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setAction(null)
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}

      {isAdmin ? (
        <form
          onSubmit={submitNew}
          noValidate
          aria-label="Issue a key"
          className="flex flex-wrap items-end gap-2"
        >
          <Field label="New key name" htmlFor={`${id}-name`}>
            <TextInput
              ref={nameRef}
              id={`${id}-name`}
              value={name}
              maxLength={80}
              autoComplete="off"
              spellCheck={false}
              disabled={disabled}
              aria-invalid={show && !nameOk ? true : undefined}
              onChange={(e) => {
                setName(e.target.value)
              }}
            />
          </Field>
          <Button type="submit" loading={busy} disabled={disabled}>
            Issue key
          </Button>
        </form>
      ) : null}
      {show && !nameOk ? (
        <p className="text-sm text-coral-ink">
          Name the key with letters, digits, space, dot, underscore or hyphen (up to 80).
        </p>
      ) : null}
      {disabled && isAdmin ? (
        <p className="text-sm text-text-subtle">Enable the source to issue or rotate keys.</p>
      ) : null}
      {failure !== null ? <Fail prefix="No key was issued." error={failure} /> : null}
    </div>
  )
}
