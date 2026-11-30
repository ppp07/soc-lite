import type { UseMutationResult } from '@tanstack/react-query'

import { describeError } from '../../api/errors'

/** Inline result of an action: a polite success message or an alert with plain-language cause. */
export function MutationFeedback({
  mutation,
  success,
}: {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- feedback is generic over every mutation
  mutation: UseMutationResult<any, Error, any, unknown>
  success: string
}) {
  if (mutation.isError) {
    const info = describeError(mutation.error)
    return (
      <p role="alert" className="mt-2 rounded-md bg-coral-soft p-3 text-sm text-coral-ink">
        <strong>{info.title}.</strong> {info.message}
      </p>
    )
  }
  if (mutation.isSuccess) {
    return (
      <p role="status" className="mt-2 text-sm text-status-ok-ink">
        {success}
      </p>
    )
  }
  return <p role="status" className="sr-only" />
}
