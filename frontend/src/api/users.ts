import { request } from './http'
import { apiKeyListSchema } from './schemas/sources'
import { userListSchema, userSchema } from './schemas/users'
import type { Role } from './schemas/workflow'

export const listUsers = (signal?: AbortSignal) =>
  request('/users', { schema: userListSchema, signal })

export interface UserCreate {
  username: string
  email: string
  password: string
  role: Role
}
/**
 * Carries a password. A plain function, not a React Query mutation, so the password is never
 * kept in the mutation cache (which retains a mutation's variables).
 */
export const createUser = (body: UserCreate) =>
  request('/users', { method: 'POST', body, schema: userSchema })

export interface UserChange {
  role?: Role
  is_active?: boolean
}
export const updateUser = (id: string, body: UserChange) =>
  request(`/users/${encodeURIComponent(id)}`, { method: 'PATCH', body, schema: userSchema })

export const listApiKeys = (signal?: AbortSignal) =>
  request('/api-keys', { schema: apiKeyListSchema, signal })
