import { request } from './http'
import { sessionUserSchema, tokenResponseSchema } from './schemas/workflow'

/** POST /auth/login. Sends no token; a 401 here means bad credentials, not an expired session. */
export const login = (username: string, password: string, signal?: AbortSignal) =>
  request('/auth/login', {
    method: 'POST',
    body: { username, password },
    schema: tokenResponseSchema,
    auth: false,
    signal,
  })

export const fetchMe = (signal?: AbortSignal) =>
  request('/auth/me', { schema: sessionUserSchema, signal })
