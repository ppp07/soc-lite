import { Plus, RotateCw } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'

import { describeError } from '../../api/errors'
import type { ApiKeyPublic } from '../../api/schemas/sources'
import type { User } from '../../api/schemas/users'
import { roleSchema, type Role } from '../../api/schemas/workflow'
import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { Select } from '../../components/ui/Field'
import { Table, Td, Th, THead, Tr } from '../../components/ui/Table'
import { formatUtcLongDateTime } from '../../lib/format'
import { visibleText } from '../../lib/safeText'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { ListState } from '../workflow/ListState'
import { lockReason, ROLE_HELP, ROLE_LABEL } from './labels'
import { useApiKeys, useRevokeApiKey, useUpdateUser, useUsers } from './queries'
import { UserCreateDialog } from './UserCreateDialog'

type Pending =
  { kind: 'role'; user: User; role: Role } | { kind: 'deactivate' | 'reactivate'; user: User }

const when = (iso: string | null | undefined): ReactNode =>
  iso ? (
    <time dateTime={iso}>{formatUtcLongDateTime(iso)}</time>
  ) : (
    <span className="text-text-subtle">Never</span>
  )

export default function AdminPage() {
  const { user: me } = useAuth()
  const users = useUsers()
  const [creating, setCreating] = useState(false)
  // Deep links from the audit log. Only ever compared with loaded ids, never trusted or rendered.
  const [search] = useSearchParams()
  const focusUser = search.get('user')
  const focusKey = search.get('key')
  return (
    <>
      <PageHeader
        title={ROUTES.admin.title}
        description="Who can sign in and what they may do. Changes take effect at once and end the person's current sessions; every change is recorded in the audit log."
      />
      <div className="space-y-section">
        <Card>
          <CardHeader
            title="Users"
            description="The system always keeps at least one active administrator."
            actions={
              <div className="flex gap-2">
                <Button
                  size="sm"
                  leadingIcon={<Plus className="size-4" aria-hidden="true" />}
                  onClick={() => {
                    setCreating(true)
                  }}
                >
                  New user
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  loading={users.isFetching && !users.isPending}
                  leadingIcon={<RotateCw className="size-4" aria-hidden="true" />}
                  onClick={() => {
                    void users.refetch()
                  }}
                >
                  Refresh
                </Button>
              </div>
            }
          />
          <CardBody>
            <ListState
              query={users}
              label="users"
              isEmpty={(d) => d.items.length === 0}
              empty={{ title: 'No users', message: 'The server reported no users.' }}
            >
              {(data) => <UsersPanel users={data.items} selfId={me?.id} focusId={focusUser} />}
            </ListState>
          </CardBody>
          <CardFooter>
            <Badge>Live data</Badge>
            <span>From the users API. Passwords are never shown or returned.</span>
          </CardFooter>
        </Card>
        <UnattachedKeys focusId={focusKey} />
      </div>
      {creating ? (
        <UserCreateDialog
          onClose={() => {
            setCreating(false)
          }}
        />
      ) : null}
    </>
  )
}

function UsersPanel({
  users,
  selfId,
  focusId,
}: {
  users: readonly User[]
  selfId: string | undefined
  focusId: string | null
}) {
  const update = useUpdateUser()
  const [pending, setPending] = useState<Pending | null>(null)
  const cancel = () => {
    setPending(null)
    update.reset()
  }
  const apply = () => {
    if (!pending) return
    const change =
      pending.kind === 'role'
        ? { role: pending.role }
        : { is_active: pending.kind === 'reactivate' }
    update.mutate(
      { id: pending.user.id, change },
      {
        onSuccess: () => {
          setPending(null)
        },
      },
    )
  }
  const name = pending ? visibleText(pending.user.username) : ''

  const missing = focusId !== null && !users.some((u) => u.id === focusId)
  return (
    <div className="space-y-3">
      {missing ? (
        <p role="status" className="rounded-md bg-surface-sunken p-3 text-sm text-text-muted">
          The user from the link is not in this list.
        </p>
      ) : null}
      <Table caption="Users">
        <THead>
          <Tr>
            <Th>User</Th>
            <Th>Role</Th>
            <Th>State</Th>
            <Th>Last sign-in (UTC)</Th>
            <Th>Created (UTC)</Th>
            <Th>Actions</Th>
          </Tr>
        </THead>
        <tbody>
          {users.map((u) => {
            const lock = lockReason(u, selfId, users)
            return (
              <Tr
                key={u.id}
                aria-current={u.id === focusId ? 'true' : undefined}
                className={u.id === focusId ? 'bg-accent-soft' : undefined}
              >
                <Td className="min-w-48 [overflow-wrap:anywhere]">
                  <span className="font-medium">{visibleText(u.username)}</span>
                  {u.id === selfId ? <Badge className="ml-2">You</Badge> : null}
                  <div className="text-text-subtle">{visibleText(u.email)}</div>
                </Td>
                <Td>
                  <Badge tone={u.role === 'admin' ? 'accent' : 'neutral'}>
                    {ROLE_LABEL[u.role]}
                  </Badge>
                </Td>
                <Td>
                  <Badge tone={u.is_active ? 'ok' : 'neutral'}>
                    {u.is_active ? 'Active' : 'Inactive'}
                  </Badge>
                </Td>
                <Td className="whitespace-nowrap">{when(u.last_login_at)}</Td>
                <Td className="whitespace-nowrap">{when(u.created_at)}</Td>
                <Td className="min-w-56">
                  <div className="flex flex-wrap gap-1">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={lock !== null || update.isPending}
                      aria-label={`Change role of ${u.username}`}
                      onClick={() => {
                        update.reset()
                        setPending({ kind: 'role', user: u, role: u.role })
                      }}
                    >
                      Change role
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={(lock !== null && u.is_active) || update.isPending}
                      aria-label={`${u.is_active ? 'Deactivate' : 'Reactivate'} ${u.username}`}
                      onClick={() => {
                        update.reset()
                        setPending({ kind: u.is_active ? 'deactivate' : 'reactivate', user: u })
                      }}
                    >
                      {u.is_active ? 'Deactivate' : 'Reactivate'}
                    </Button>
                  </div>
                  {lock !== null ? <p className="mt-1 text-xs text-text-subtle">{lock}</p> : null}
                </Td>
              </Tr>
            )
          })}
        </tbody>
      </Table>

      {pending ? (
        <div
          role="alertdialog"
          aria-label="Confirm user change"
          className="rounded-md bg-surface-sunken p-3 text-sm"
        >
          {pending.kind === 'role' ? (
            <>
              <label htmlFor="pending-role" className="mb-1 block font-medium">
                New role for {name}
              </label>
              <Select
                id="pending-role"
                value={pending.role}
                className="max-w-56"
                onChange={(e) => {
                  setPending({ ...pending, role: roleSchema.parse(e.target.value) })
                }}
              >
                {roleSchema.options.map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABEL[r]}
                  </option>
                ))}
              </Select>
              <p className="mt-1 text-text-muted">{ROLE_HELP[pending.role]}</p>
            </>
          ) : pending.kind === 'deactivate' ? (
            <p>
              Deactivate <strong>{name}</strong>? They can no longer sign in, and their current
              sessions end now.
            </p>
          ) : (
            <p>
              Reactivate <strong>{name}</strong>? They can sign in again. Sessions from before are
              not restored.
            </p>
          )}
          {pending.kind === 'role' && pending.role !== pending.user.role ? (
            <p className="mt-1 text-text-muted">
              Their current sessions end when the role changes.
            </p>
          ) : null}
          <div className="mt-2 flex gap-2">
            <Button
              size="sm"
              loading={update.isPending}
              disabled={pending.kind === 'role' && pending.role === pending.user.role}
              onClick={apply}
            >
              {pending.kind === 'role'
                ? 'Change role'
                : pending.kind === 'deactivate'
                  ? `Deactivate ${name}`
                  : `Reactivate ${name}`}
            </Button>
            <Button variant="secondary" size="sm" onClick={cancel}>
              Cancel
            </Button>
          </div>
          {update.isError ? (
            <p role="alert" className="mt-2 rounded-md bg-coral-soft p-3 text-coral-ink">
              <strong>Not changed.</strong> {describeError(update.error).title}.{' '}
              {describeError(update.error).message}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

/**
 * Keys of sources are managed on the Sources page. This lists only the keys attached to no source
 * (created before sources existed or directly through the API), so they can still be seen and revoked.
 */
function UnattachedKeys({ focusId }: { focusId: string | null }) {
  const keys = useApiKeys()
  const revoke = useRevokeApiKey()
  const [target, setTarget] = useState<ApiKeyPublic | null>(null)
  return (
    <Card>
      <CardHeader
        title="API keys not attached to a source"
        description="Keys that belong to a source are managed on the Sources page. Anything listed here can only be revoked."
      />
      <CardBody>
        {focusId !== null &&
        keys.data &&
        !keys.data.items.some((k) => k.id === focusId && !k.source_id) ? (
          <p
            role="status"
            className="mb-3 rounded-md bg-surface-sunken p-3 text-sm text-text-muted"
          >
            The key from the link is not listed here. Keys that belong to a source are managed on
            the Sources page.
          </p>
        ) : null}
        <ListState
          query={keys}
          label="API keys"
          isEmpty={(d) => d.items.filter((k) => !k.source_id).length === 0}
          empty={{ title: 'No unattached keys', message: 'Every API key belongs to a source.' }}
        >
          {(data) => (
            <div className="space-y-3">
              <Table caption="API keys not attached to a source">
                <THead>
                  <Tr>
                    <Th>Name</Th>
                    <Th>Key</Th>
                    <Th>State</Th>
                    <Th>Last used (UTC)</Th>
                    <Th>Actions</Th>
                  </Tr>
                </THead>
                <tbody>
                  {data.items
                    .filter((k) => !k.source_id)
                    .map((k) => (
                      <Tr
                        key={k.id}
                        aria-current={k.id === focusId ? 'true' : undefined}
                        className={k.id === focusId ? 'bg-accent-soft' : undefined}
                      >
                        <Td className="[overflow-wrap:anywhere]">{visibleText(k.name)}</Td>
                        <Td mono>{visibleText(k.key_prefix)}…</Td>
                        <Td>
                          <Badge tone={k.revoked ? 'neutral' : 'ok'}>
                            {k.revoked ? 'Revoked' : 'Active'}
                          </Badge>
                        </Td>
                        <Td className="whitespace-nowrap">{when(k.last_used_at)}</Td>
                        <Td>
                          {k.revoked ? null : (
                            <Button
                              variant="ghost"
                              size="sm"
                              aria-label={`Revoke key ${k.name}`}
                              onClick={() => {
                                revoke.reset()
                                setTarget(k)
                              }}
                            >
                              Revoke
                            </Button>
                          )}
                        </Td>
                      </Tr>
                    ))}
                </tbody>
              </Table>
              {target ? (
                <div
                  role="alertdialog"
                  aria-label="Confirm revoking"
                  className="rounded-md bg-surface-sunken p-3 text-sm"
                >
                  <p>
                    Revoke <strong>{visibleText(target.name)}</strong>? Anything using it stops
                    being able to send events, immediately. This cannot be undone.
                  </p>
                  <div className="mt-2 flex gap-2">
                    <Button
                      size="sm"
                      loading={revoke.isPending}
                      onClick={() => {
                        revoke.mutate(target.id, {
                          onSuccess: () => {
                            setTarget(null)
                          },
                        })
                      }}
                    >
                      Revoke {visibleText(target.name)}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setTarget(null)
                      }}
                    >
                      Keep key
                    </Button>
                  </div>
                  {revoke.isError ? (
                    <p role="alert" className="mt-2 rounded-md bg-coral-soft p-3 text-coral-ink">
                      <strong>Not revoked.</strong> {describeError(revoke.error).title}.{' '}
                      {describeError(revoke.error).message}
                    </p>
                  ) : null}
                </div>
              ) : null}
            </div>
          )}
        </ListState>
      </CardBody>
    </Card>
  )
}
