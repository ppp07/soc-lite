import { HttpResponse, http } from 'msw'

import type { ApiKeyPublic, Source, SourceDetail } from '../api/schemas/sources'
import type { User } from '../api/schemas/users'
import { server } from './server'

const T = '2026-12-01T10:00:00Z'
export const hex = (n: number): string => n.toString(16).padStart(24, '0')

/** The signed-in user in `renderApp` has this id and the name "ann". */
export const SELF_ID = '2'.repeat(24)

/** A distinctive value, so a test can search everything the page produced for it. */
export const SECRET = 'soc_live_SECRETKEYVALUE0123456789abcdefghij'

export const makeKey = (over: Partial<ApiKeyPublic> = {}): ApiKeyPublic => ({
  id: hex(500),
  name: 'edge-collector',
  key_prefix: 'test_key_prefix_placeholder',
  scopes: ['ingest:write'],
  created_at: T,
  last_used_at: null,
  revoked: false,
  source_id: hex(100),
  expires_at: null,
  ...over,
})

export const makeSource = (over: Partial<SourceDetail> = {}): SourceDetail => ({
  id: hex(100),
  name: 'edge-web-01',
  kind: 'generic_http',
  description: 'Edge web server log shipper',
  status: 'active',
  allowed_apps: ['sshd'],
  created_by: SELF_ID,
  created_at: T,
  updated_at: T,
  last_seen_at: '2026-12-05T08:30:00Z',
  last_error_at: null,
  last_error: null,
  stats: { batches: 12, accepted: 1500, duplicates: 3, rejected: 7, failed: 1, rate_limited: 0 },
  active_keys: 1,
  keys: [makeKey()],
  ...over,
})

export const makeUser = (over: Partial<User> = {}): User => ({
  id: hex(1),
  email: 'bob@example.test',
  username: 'bob',
  role: 'analyst',
  is_active: true,
  created_at: T,
  last_login_at: '2026-12-05T07:00:00Z',
  ...over,
})

const toListItem = (s: SourceDetail): Source => {
  const { keys: _keys, ...rest } = s
  void _keys
  return { ...rest, active_keys: _keys.filter((k) => !k.revoked).length }
}

export interface Calls {
  method: string
  path: string
  body?: unknown
}

/** A small stateful fake of the sources, keys and users APIs. Records every write. */
export function serveAdminApi(state: {
  sources?: SourceDetail[]
  users?: User[]
  unattached?: ApiKeyPublic[]
}) {
  const sources = (state.sources ??= [makeSource()])
  const users = (state.users ??= [
    makeUser({ id: SELF_ID, username: 'ann', email: 'ann@example.test', role: 'admin' }),
    makeUser(),
  ])
  const unattached = (state.unattached ??= [])
  const calls: Calls[] = []
  const problem = (status: number, title: string, detail: string) =>
    HttpResponse.json({ type: 'about:blank', title, status, detail }, { status })

  server.use(
    http.get('*/api/v1/sources', () => HttpResponse.json({ items: sources.map(toListItem) })),
    http.get('*/api/v1/sources/:id', ({ params }) => {
      const s = sources.find((x) => x.id === params['id'])
      return s ? HttpResponse.json(s) : problem(404, 'Not Found', 'No such source')
    }),
    http.post('*/api/v1/sources', async ({ request }) => {
      const body = (await request.json()) as Record<string, unknown>
      calls.push({ method: 'POST', path: '/sources', body })
      if (sources.some((s) => s.name === body['name'])) {
        return problem(409, 'Conflict', 'A source with that name already exists.')
      }
      const created = makeSource({
        id: hex(100 + sources.length + 1),
        name: String(body['name']),
        kind: body['kind'] as Source['kind'],
        description: String(body['description']),
        allowed_apps: body['allowed_apps'] as string[],
        keys: [],
        active_keys: 0,
      })
      sources.push(created)
      return HttpResponse.json(toListItem(created), { status: 201 })
    }),
    http.patch('*/api/v1/sources/:id', async ({ request, params }) => {
      const body = (await request.json()) as Partial<Source>
      calls.push({ method: 'PATCH', path: `/sources/${String(params['id'])}`, body })
      const s = sources.find((x) => x.id === params['id'])
      if (!s) return problem(404, 'Not Found', 'No such source')
      Object.assign(s, body, { updated_at: '2026-12-06T12:00:00Z' })
      return HttpResponse.json(toListItem(s))
    }),
    http.post('*/api/v1/sources/:id/keys', async ({ request, params }) => {
      const body = (await request.json()) as { name: string }
      calls.push({ method: 'POST', path: `/sources/${String(params['id'])}/keys`, body })
      const s = sources.find((x) => x.id === params['id'])
      if (!s) return problem(404, 'Not Found', 'No such source')
      if (s.status !== 'active')
        return problem(409, 'Conflict', 'Cannot issue a key for a disabled source.')
      const key = makeKey({ id: hex(600 + s.keys.length), name: body.name, source_id: s.id })
      s.keys.push(key)
      return HttpResponse.json({ ...key, api_key: SECRET }, { status: 201 })
    }),
    http.post('*/api/v1/sources/:id/keys/:keyId/rotate', async ({ request, params }) => {
      const body = (await request.json()) as { grace_hours: number }
      calls.push({
        method: 'POST',
        path: `/sources/${String(params['id'])}/keys/${String(params['keyId'])}/rotate`,
        body,
      })
      const s = sources.find((x) => x.id === params['id'])
      const old = s?.keys.find((k) => k.id === params['keyId'])
      if (!s || !old) return problem(404, 'Not Found', 'No such key')
      old.expires_at = '2026-12-07T12:00:00Z'
      const key = makeKey({
        id: hex(700 + s.keys.length),
        name: `${old.name} (rotated)`,
        source_id: s.id,
      })
      s.keys.push(key)
      return HttpResponse.json({ ...key, api_key: SECRET }, { status: 201 })
    }),
    http.delete('*/api/v1/api-keys/:id', ({ params }) => {
      calls.push({ method: 'DELETE', path: `/api-keys/${String(params['id'])}` })
      const all = [...sources.flatMap((s) => s.keys), ...unattached]
      const key = all.find((k) => k.id === params['id'])
      if (!key) return problem(404, 'Not Found', 'No such key')
      key.revoked = true
      return new HttpResponse(null, { status: 204 })
    }),
    http.get('*/api/v1/api-keys', () =>
      HttpResponse.json({ items: [...sources.flatMap((s) => s.keys), ...unattached] }),
    ),
    http.get('*/api/v1/users', () => HttpResponse.json({ items: users })),
    http.post('*/api/v1/users', async ({ request }) => {
      const body = (await request.json()) as Record<string, string>
      calls.push({ method: 'POST', path: '/users', body })
      if ((body['password'] ?? '').length < 12) {
        return problem(422, 'Unprocessable Content', 'Password must be at least 12 characters.')
      }
      const created = makeUser({
        id: hex(900 + users.length),
        username: body['username'] ?? '',
        email: body['email'] ?? '',
        role: (body['role'] ?? 'viewer') as User['role'],
        last_login_at: null,
      })
      users.push(created)
      return HttpResponse.json(created, { status: 201 })
    }),
    http.patch('*/api/v1/users/:id', async ({ request, params }) => {
      const body = (await request.json()) as Partial<User>
      calls.push({ method: 'PATCH', path: `/users/${String(params['id'])}`, body })
      const u = users.find((x) => x.id === params['id'])
      if (!u) return problem(404, 'Not Found', 'No such user')
      Object.assign(u, body)
      return HttpResponse.json(u)
    }),
  )
  return { sources, users, unattached, calls }
}
