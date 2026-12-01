import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { createQueryClient } from '../../api/queryClient'
import type * as StreamModule from '../../api/stream'
import type { StreamOptions } from '../../api/stream'
import { server } from '../../test/server'
import { resetSession } from '../../test/workflowFixtures'
import { AuthProvider } from '../auth/AuthProvider'
import { useAuth } from '../auth/useAuth'
import { LiveUpdates } from './LiveUpdates'

const started: StreamOptions[] = []
vi.mock('../../api/stream', async (importOriginal) => ({
  ...(await importOriginal<typeof StreamModule>()),
  runStream: vi.fn((options: StreamOptions) => {
    started.push(options)
    return new Promise<void>((resolve) => {
      options.signal.addEventListener('abort', () => {
        resolve()
      })
    })
  }),
}))

afterEach(() => {
  started.length = 0
  resetSession()
})

function SignOutButton() {
  const { signOut } = useAuth()
  return (
    <button type="button" onClick={signOut}>
      out
    </button>
  )
}

const session = {
  access_token: 'tok',
  token_type: 'bearer',
  expires_in: 900,
  user: {
    id: '2'.repeat(24),
    username: 'ann',
    email: 'a@example.com',
    role: 'analyst',
    is_active: true,
    created_at: '2026-12-01T00:00:00Z',
    last_login_at: null,
  },
}

describe('LiveUpdates', () => {
  it('opens a stream only while signed in, and aborts it on sign-out', async () => {
    server.use(http.post('*/api/v1/auth/refresh', () => HttpResponse.json(session)))
    render(
      <QueryClientProvider client={createQueryClient({ retry: false })}>
        <AuthProvider>
          <LiveUpdates />
          <SignOutButton />
        </AuthProvider>
      </QueryClientProvider>,
    )
    await waitFor(() => {
      expect(started).toHaveLength(1)
    })
    const options = started[0]
    expect(options?.url).toBe('/api/v1/stream')
    expect(options?.signal.aborted).toBe(false)
    await userEvent.click(screen.getByRole('button', { name: 'out' }))
    await waitFor(() => {
      expect(options?.signal.aborted).toBe(true)
    })
  })

  it('does not open a stream for a signed-out visitor', async () => {
    render(
      <QueryClientProvider client={createQueryClient({ retry: false })}>
        <AuthProvider>
          <LiveUpdates />
        </AuthProvider>
      </QueryClientProvider>,
    )
    await new Promise((r) => setTimeout(r, 50))
    expect(started).toHaveLength(0)
  })
})
