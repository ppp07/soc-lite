import { request } from './http'
import { eventDetailSchema, eventPageSchema } from './schemas/events'

/** Query parameters of GET /events that the Events page uses (all optional). */
export interface EventQuery {
  from?: string | undefined // ISO-8601 with timezone, inclusive
  to?: string | undefined // exclusive
  source_app?: string | undefined
  source_ip?: string | undefined
  method?: string | undefined
  status_code?: number | undefined
  status_class?: number | undefined
  path?: string | undefined
  path_prefix?: string | undefined
  host?: string | undefined
  username?: string | undefined
  cursor?: string | undefined
  limit: number
}

export const listEvents = (query: EventQuery, signal?: AbortSignal) =>
  request('/events', { schema: eventPageSchema, query: { ...query }, signal })

export const getEvent = (id: string, signal?: AbortSignal) =>
  request(`/events/${encodeURIComponent(id)}`, { schema: eventDetailSchema, signal })
