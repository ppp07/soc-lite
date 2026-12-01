import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'

import { apiConfig } from '../../api/config'
import { getAccessToken, refreshAccessToken } from '../../api/session'
import { runStream } from '../../api/stream'
import { useAuth } from '../auth/useAuth'
import { setLiveStatus } from './liveStatus'
import { invalidateTopics } from './topics'

/**
 * Keeps one invalidation stream open while someone is signed in, and closes it on sign-out.
 * Renders nothing. It is mounted once, by the app entry point (not by tests), so a failure here
 * can only ever cost freshness: the dashboard polls on its own as a floor.
 */
export function LiveUpdates() {
  const client = useQueryClient()
  const userId = useAuth().user?.id
  // Bumped when the browser comes back online so a stream that gave up starts again.
  const [generation, setGeneration] = useState(0)

  useEffect(() => {
    const restart = () => {
      setGeneration((n) => n + 1)
    }
    window.addEventListener('online', restart)
    return () => {
      window.removeEventListener('online', restart)
    }
  }, [])

  useEffect(() => {
    if (userId === undefined) return undefined
    const controller = new AbortController()
    void runStream({
      url: `${apiConfig.baseUrl}/stream`,
      getToken: getAccessToken,
      refresh: refreshAccessToken,
      onInvalidate: (topics) => {
        invalidateTopics(client, topics)
      },
      onState: setLiveStatus,
      signal: controller.signal,
    })
    return () => {
      controller.abort()
      setLiveStatus('stopped')
    }
  }, [client, userId, generation])

  return null
}
