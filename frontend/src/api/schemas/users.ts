import { z } from 'zod'

import { isoDateTime } from './common'
import { roleSchema } from './workflow'

/** LIVE contract for GET/POST/PATCH /users (backend `UserPublic`; no password material ever). */
export const userSchema = z.object({
  id: z.string(),
  email: z.string(),
  username: z.string(),
  role: roleSchema,
  is_active: z.boolean(),
  created_at: isoDateTime,
  last_login_at: isoDateTime.nullable().optional(),
})
export type User = z.infer<typeof userSchema>
export const userListSchema = z.object({ items: z.array(userSchema) })
