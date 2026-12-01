import { QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { RefreshUnavailableError, getAccessToken, setAccessToken } from '../../api/session'
import { createQueryClient } from '../../api/queryClient'
import { AuthProvider } from './AuthProvider'
import { useAuth } from './useAuth'

const refreshSession = vi.fn()
vi.mock('../../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(() => Promise.resolve()),
  refreshSession: (...args: unknown[]) => refreshSession(...args) as unknown,
}))

const session = {
  access_token: 'tok',
  token_type: 'bearer',
  expires_in: 1, // renewal is floored to 5 s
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

function Who() {
  const { user } = useAuth()
  return <p>{user ? `in:${user.username}` : 'out'}</p>
}

const mount = () =>
  render(
    <QueryClientProvider client={createQueryClient({ retry: false })}>
      <AuthProvider>
        <Who />
      </AuthProvider>
    </QueryClientProvider>,
  )

beforeEach(() => {
  vi.useFakeTimers()
  refreshSession.mockReset()
})
afterEach(() => {
  vi.useRealTimers()
  setAccessToken(null)
})

describe('scheduled renewal under trouble', () => {
  it('retries a bounded number of times with growing pauses, stays signed in, then stops', async () => {
    refreshSession.mockResolvedValueOnce(session) // restore works
    refreshSession.mockRejectedValue(new RefreshUnavailableError()) // then the network goes away
    mount()
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(screen.getByText('in:ann')).toBeVisible()
    expect(refreshSession).toHaveBeenCalledTimes(1)

    // first renewal at 5 s, then retries after 10 s, 20 s, 40 s, 80 s, 160 s
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    expect(refreshSession).toHaveBeenCalledTimes(2)
    for (const [pause, total] of [
      [10_000, 3],
      [20_000, 4],
      [40_000, 5],
      [80_000, 6],
      [160_000, 7],
    ] as const) {
      await act(() => vi.advanceTimersByTimeAsync(pause - 1))
      expect(refreshSession).toHaveBeenCalledTimes(total - 1) // not early
      await act(() => vi.advanceTimersByTimeAsync(1))
      expect(refreshSession).toHaveBeenCalledTimes(total)
    }
    // bounded: no more attempts however long we wait, and the user is still signed in
    await act(() => vi.advanceTimersByTimeAsync(60 * 60_000))
    expect(refreshSession).toHaveBeenCalledTimes(7)
    expect(screen.getByText('in:ann')).toBeVisible()
    expect(getAccessToken()).toBe('tok')
  })

  it('a successful retry resets the schedule', async () => {
    refreshSession
      .mockResolvedValueOnce(session)
      .mockRejectedValueOnce(new RefreshUnavailableError())
      .mockResolvedValue({ ...session, access_token: 'tok-2' })
    mount()
    await act(() => vi.advanceTimersByTimeAsync(5_000)) // renewal fails
    await act(() => vi.advanceTimersByTimeAsync(10_000)) // retry succeeds
    expect(getAccessToken()).toBe('tok-2')
    expect(screen.getByText('in:ann')).toBeVisible()
  })

  it('a definite refusal (session revoked) does sign the user out, immediately and once', async () => {
    refreshSession.mockResolvedValueOnce(session).mockResolvedValue(null)
    mount()
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    expect(screen.getByText('out')).toBeVisible()
    expect(getAccessToken()).toBeNull()
    await act(() => vi.advanceTimersByTimeAsync(60 * 60_000))
    expect(refreshSession).toHaveBeenCalledTimes(2) // restore + one renewal, nothing more
  })
})
