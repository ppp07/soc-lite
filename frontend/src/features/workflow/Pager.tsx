import { ChevronLeft, ChevronRight } from 'lucide-react'

import { Button } from '../../components/ui/Button'

interface PagerProps {
  page: number
  hasPrevious: boolean
  hasNext: boolean
  busy: boolean
  onPrevious: () => void
  onNext: () => void
}

export function Pager({ page, hasPrevious, hasNext, busy, onPrevious, onNext }: PagerProps) {
  if (!hasPrevious && !hasNext) return null
  return (
    <nav aria-label="Pagination" className="flex items-center justify-between gap-3 pt-4">
      <Button
        variant="secondary"
        size="sm"
        disabled={!hasPrevious || busy}
        onClick={onPrevious}
        leadingIcon={<ChevronLeft className="size-4" aria-hidden="true" />}
      >
        Previous
      </Button>
      <span className="text-sm text-text-muted" aria-live="polite">
        Page {page}
      </span>
      <Button
        variant="secondary"
        size="sm"
        disabled={!hasNext || busy}
        onClick={onNext}
        leadingIcon={<ChevronRight className="size-4" aria-hidden="true" />}
      >
        Next
      </Button>
    </nav>
  )
}
