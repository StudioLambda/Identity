import { LocalTime } from '@studiolambda/design'
import { type Webhook } from 'console:api/schema'

/**
 * Props for the LastCall component.
 */
interface LastCallProps {
  /**
   * The webhook that was called.
   */
  readonly webhook: Webhook
}

/**
 * Says how an answer went, or that there was none.
 */
function describeStatus(status: number | null) {
  if (status === null) {
    return 'No answer'
  }

  return status >= 200 && status < 300 ? 'Worked' : `Failed with ${status}`
}

/**
 * Renders how the last call of a webhook went, and when that was.
 */
export function LastCall({ webhook }: LastCallProps) {
  if (webhook.last_call_at === null) {
    return 'Never'
  }

  return (
    <>
      {describeStatus(webhook.last_call_status)}, <LocalTime value={webhook.last_call_at} />
    </>
  )
}
