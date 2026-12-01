import { ShieldOff } from 'lucide-react'
import { Outlet } from 'react-router'

import { EmptyState } from '../../components/EmptyState'
import { PageHeader } from '../../components/PageHeader'
import { LinkButton } from '../../components/ui/LinkButton'
import { DEFAULT_PATH } from '../../routes'
import { useAuth } from './useAuth'

/** Nested inside RequireAuth: administrative areas are for admins only (the API enforces it too). */
export function RequireAdmin() {
  const { isAdmin } = useAuth()
  if (isAdmin) return <Outlet />
  return (
    <>
      <PageHeader title="Access denied" eyebrow="Error 403" />
      <EmptyState icon={ShieldOff} title="Administrators only">
        Your role does not allow access to this area. Ask an administrator if you need it.
      </EmptyState>
      <div className="mt-stack">
        <LinkButton to={DEFAULT_PATH}>Back to the dashboard</LinkButton>
      </div>
    </>
  )
}
