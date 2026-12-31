import { type WebhookUpdate } from 'console:api/schema'
import { toKind } from 'console:events/kinds'

/**
 * Reads the fields of WebhookFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @returns Everything about a webhook that can change. Without events it
 * asks for all of them.
 *
 * @example
 * await send('patch', '/webhooks/{webhook_id}', { path, body: readWebhook(data) })
 */
export function readWebhook(data: FormData) {
  const events = data.getAll('events').map((words) => toKind(String(words)))

  return {
    name: String(data.get('name')),
    address: String(data.get('address')).trim(),
    events: events.length === 0 ? null : events,
    enabled: data.has('enabled'),
  } satisfies WebhookUpdate
}
