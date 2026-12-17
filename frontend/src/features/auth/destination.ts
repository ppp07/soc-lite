import { landingPathFor } from '../../routes'
import type { EndedSession, SignedInUser } from './AuthContext'

/**
 * Where a freshly signed-in user goes. `wanted` is an already-validated in-app path ('' if none).
 *
 * A wanted page is honoured only for the person it belongs to: nothing ended before them, or it
 * was THEIR session that ended. Someone else's page is never handed to the next user. The
 * administrator entrance additionally ignores a wanted page unless the same administrator is
 * resuming an expired session; otherwise it opens Administration.
 */
export function destinationAfterSignIn(
  user: SignedInUser,
  wanted: string,
  ended: EndedSession | null,
  entrance: 'analyst' | 'admin',
): string {
  const sameSession = ended === null || ended.userId === user.id
  if (wanted !== '' && sameSession) {
    if (entrance === 'analyst') return wanted
    if (ended !== null && ended.reason === 'expired') return wanted
  }
  return landingPathFor(user.role)
}
