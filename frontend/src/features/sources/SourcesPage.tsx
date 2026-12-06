import { Plus, RotateCw } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router'

import { PageHeader } from '../../components/PageHeader'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { ListState } from '../workflow/ListState'
import { IssuedKeyDialog } from './IssuedKeyDialog'
import { SourceCreateDialog } from './SourceCreateDialog'
import { SourceDrawer } from './SourceDrawer'
import { SourcesTable } from './SourcesTable'
import { useSources } from './queries'
import { useIssuedKey } from './useIssuedKey'

const SOURCE_ID = /^[0-9a-f]{24}$/

export default function SourcesPage() {
  const { isAdmin } = useAuth()
  const query = useSources()
  const [search, setSearch] = useSearchParams()
  const [creating, setCreating] = useState(false)
  const key = useIssuedKey()
  const raw = search.get('source')
  const openId = raw !== null && SOURCE_ID.test(raw) ? raw : null

  const open = (id: string) => {
    setSearch((prev) => {
      const next = new URLSearchParams(prev)
      next.set('source', id)
      return next
    })
  }
  const close = () => {
    setSearch(
      (prev) => {
        const next = new URLSearchParams(prev)
        next.delete('source')
        return next
      },
      { replace: true },
    )
  }

  return (
    <>
      <PageHeader
        title={ROUTES.sources.title}
        description={
          isAdmin
            ? 'The systems that send events: what each may send, how healthy it is, and its API keys. Create sources, restrict their applications, and issue or revoke keys.'
            : 'The systems that send events: what each may send, how healthy it is, and which keys it holds. Administrators change them.'
        }
      />
      <aside
        aria-label="Collecting nginx logs"
        className="mb-4 rounded-md border border-border bg-surface-sunken p-3 text-sm text-text-muted"
      >
        <strong className="text-text">Collecting nginx logs?</strong> The nginx collector sends
        events with the application name <code className="type-data">nginx</code>. A source with an
        allow-list must include <code className="type-data">nginx</code> in its allowed
        applications, or the server rejects those events and the collector stops. An empty list
        accepts any application.
      </aside>
      {key.ended !== null ? (
        <p role="status" className="mb-4 rounded-md bg-surface-sunken p-3 text-sm">
          {key.ended === 'idle'
            ? 'The new key was cleared after 2 minutes of inactivity. It cannot be shown again. If you did not save it, revoke it and issue a new one.'
            : 'The new key was cleared when you signed out. If you did not save it, revoke it and issue a new one.'}{' '}
          <button type="button" className="underline" onClick={key.dismissNotice}>
            Dismiss
          </button>
        </p>
      ) : null}
      <Card>
        <CardHeader
          title="Sources"
          description="Select a source to see its keys and settings."
          actions={
            <div className="flex gap-2">
              {isAdmin ? (
                <Button
                  size="sm"
                  leadingIcon={<Plus className="size-4" aria-hidden="true" />}
                  onClick={() => {
                    setCreating(true)
                  }}
                >
                  New source
                </Button>
              ) : null}
              <Button
                variant="secondary"
                size="sm"
                loading={query.isFetching && !query.isPending}
                leadingIcon={<RotateCw className="size-4" aria-hidden="true" />}
                onClick={() => {
                  void query.refetch()
                }}
              >
                Refresh
              </Button>
            </div>
          }
        />
        <CardBody>
          <ListState
            query={query}
            label="sources"
            isEmpty={(d) => d.items.length === 0}
            empty={{
              title: 'No sources yet',
              message: isAdmin
                ? 'Create a source, then issue it a key for a collector or application to send events with.'
                : 'An administrator has not registered any source yet.',
            }}
          >
            {(data) => <SourcesTable items={data.items} onOpen={open} />}
          </ListState>
        </CardBody>
        <CardFooter>
          <Badge>Live data</Badge>
          <span>From the sources API. Key values are never listed; a new key is shown once.</span>
        </CardFooter>
      </Card>
      {openId !== null ? <SourceDrawer id={openId} onClose={close} onKeyIssued={key.show} /> : null}
      {creating ? (
        <SourceCreateDialog
          onClose={() => {
            setCreating(false)
          }}
          onCreated={(id) => {
            setCreating(false)
            open(id)
          }}
        />
      ) : null}
      {key.issued !== null ? (
        <IssuedKeyDialog issued={key.issued} onActivity={key.touch} onClose={key.close} />
      ) : null}
    </>
  )
}
