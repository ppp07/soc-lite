import type { User } from '../../api/schemas/users'
import type { Role } from '../../api/schemas/workflow'

export const ROLE_LABEL: Record<Role, string> = {
  viewer: 'Viewer',
  analyst: 'Analyst',
  admin: 'Administrator',
}

export const ROLE_HELP: Record<Role, string> = {
  viewer: 'Can read alerts, events, rules and incidents. Cannot change anything.',
  analyst: 'Viewer, plus works alerts and incidents and can see sources.',
  admin: 'Everything, including users, rules, sources and API keys.',
}

/** Why a row's role and activation controls are off, or null when they are available. */
export function lockReason(
  user: User,
  self: string | undefined,
  users: readonly User[],
): string | null {
  if (user.id === self)
    return 'This is your account: you cannot change your own role or deactivate it.'
  const activeAdmins = users.filter((u) => u.role === 'admin' && u.is_active).length
  if (user.role === 'admin' && user.is_active && activeAdmins <= 1) {
    return 'This is the only active administrator. Make another user an active administrator first.'
  }
  return null
}
