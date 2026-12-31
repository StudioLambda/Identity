import { Field, Input, Switch, TagInput } from '@studiolambda/design'
import { type Webhook } from 'console:api/schema'
import { kinds, toWords } from 'console:events/kinds'

/**
 * Props for the WebhookFields component.
 */
interface WebhookFieldsProps {
  /**
   * The webhook as it is now, or nothing for a new one.
   */
  readonly webhook?: Webhook
}

/**
 * Renders the fields of everything about a webhook that can change. Read
 * them with `readWebhook`.
 */
export function WebhookFields({ webhook }: WebhookFieldsProps) {
  return (
    <>
      <Field label="Name" name="name" required>
        <Input autoComplete="off" maxLength={64} defaultValue={webhook?.name} />
      </Field>
      <Field label="Address" name="address" hint="Where the events are sent, with https." required>
        <Input type="url" autoComplete="off" maxLength={2048} defaultValue={webhook?.address} />
      </Field>
      <Field
        label="Events"
        name="events"
        hint="Such as Account locked. Empty means all of them, also those that are added later.">
        <TagInput defaultValue={webhook?.events?.map(toWords)} suggestions={kinds.map(toWords)} />
      </Field>
      <Switch
        name="enabled"
        defaultChecked={webhook?.enabled ?? true}
        hint="Events that happen while it is off are not sent later.">
        Send events
      </Switch>
    </>
  )
}
