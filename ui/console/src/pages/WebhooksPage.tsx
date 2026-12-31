'use client'

import { use, useState } from 'react'
import { Webhook } from 'lucide-react'
import { Badge, Button, Item, Link, Section, Table, TableRows } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type WebhookCreated } from 'console:api/schema'
import { FormDialog } from 'console:components/FormDialog'
import { SecretDialog } from 'console:components/SecretDialog'
import { LastCall } from 'console:webhooks/LastCall'
import { WebhookFields } from 'console:webhooks/WebhookFields'
import { readWebhook } from 'console:webhooks/readWebhook'

/**
 * Renders the servers that hear of events, and the way to add one.
 */
export function WebhooksPage() {
  const { get, send, refresh } = useApi()
  const [created, setCreated] = useState<WebhookCreated>()
  const { data: webhooks } = use(get('/webhooks', {}))

  async function create(data: FormData) {
    setCreated(await send('post', '/webhooks', { body: readWebhook(data) }))
    refresh()
  }

  const rows = webhooks.map((webhook) => ({
    id: webhook.id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<Webhook size={18} />}
            title={<Link href={`#webhooks/${webhook.id}`}>{webhook.name}</Link>}
          />
        </th>
        <td>{new URL(webhook.address).host}</td>
        <td>{webhook.events?.length ?? 'All'}</td>
        <td>
          {webhook.enabled ? <LastCall webhook={webhook} /> : <Badge size="small">Off</Badge>}
        </td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Webhooks"
      description="Your own servers that hear what happens here, right when it does."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-webhook">
          New webhook
        </Button>
      }>
      <Table caption="Webhooks" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Address</th>
            <th scope="col">Events</th>
            <th scope="col">Last call</th>
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="No webhooks yet"
              description="Add one to tell a chat, a log or your own app about events."
            />
          }
        />
      </Table>
      <FormDialog
        id="new-webhook"
        side="end"
        title="New webhook"
        submitLabel="Create"
        action={create}>
        {/* The key empties the fields after each one that is made. */}
        <WebhookFields key={created?.webhook.id} />
      </FormDialog>
      <SecretDialog
        title={`${created?.webhook.name ?? 'The webhook'} is ready`}
        label="Secret"
        secret={created?.secret}
        onClose={() => setCreated(undefined)}>
        Give this secret to the server. It checks with it that a call is from here. It is not shown
        again.
      </SecretDialog>
    </Section>
  )
}
