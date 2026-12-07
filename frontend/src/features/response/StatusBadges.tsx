import type { ExecutionStatus, StepStatus } from '../../api/schemas/response'
import { Badge } from '../../components/ui/Badge'
import { EXECUTION_STATUS_META, STEP_STATUS_META } from './meta'

export function ExecutionStatusBadge({ status }: { status: ExecutionStatus }) {
  const meta = EXECUTION_STATUS_META[status]
  return <Badge tone={meta.tone}>{meta.label}</Badge>
}

export function StepStatusBadge({ status }: { status: StepStatus }) {
  const meta = STEP_STATUS_META[status]
  return <Badge tone={meta.tone}>{meta.label}</Badge>
}
