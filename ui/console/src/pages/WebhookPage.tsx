'use client'

import { use, useState } from 'react'
import { Webhook } from 'lucide-react'
import {
  Badge,
  Button,
  CheckList,
  DescriptionItem,
  LocalTime,
  Menu,
  MenuItem,
  Text,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { openDialog } from 'console:components/openDialog'
import { Panel } from 'console:components/Panel'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { SecretDialog } from 'console:components/SecretDialog'
import { toWords } from 'console:events/kinds'
import { type PageProps } from 'console:pages/pages'
import { LastCall } from 'console:webhooks/LastCall'
import { WebhookFields } from 'console:webhooks/WebhookFields'
import { readWebhook } from 'console:webhooks/readWebhook'

/**
 * Renders a webhook, and what can be done with it.
 */
export function WebhookPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const [secret, setSecret] = useState<string>()
  const path = { webhook_id: id }
  const webhook = use(get('/webhooks/{webhook_id}', { path }))

  async function save(data: FormData) {
    await send('patch', '/webhooks/{webhook_id}', { path, body: readWebhook(data) })
    refresh()
  }

  async function test() {
    const { status, failure } = await send('post', '/webhooks/{webhook_id}/test', { path })

    if (status !== null && status >= 200 && status < 300) {
      toast('The test arrived', { status: 'success' })
    } else {
      toast(failure ?? `It answered with ${status}`, { status: 'error' })
    }

    refresh()
  }

  async function replaceSecret() {
    const answer = await send('post', '/webhooks/{webhook_id}/secret', { path })

    setSecret(answer.secret)
    refresh()
  }

  async function remove() {
    await send('delete', '/webhooks/{webhook_id}', { path })
    toast(`${webhook.name} is deleted`, { status: 'success' })
    location.hash = 'webhooks'
  }

  return (
    <ProfileLayout
      media={<Webhook size={26} />}
      title={webhook.name}
      description={webhook.address}
      badges={webhook.enabled ? undefined : <Badge size="small">Off</Badge>}
      facts={
        <>
          <DescriptionItem term="Last call">
            <LastCall webhook={webhook} />
          </DescriptionItem>
          <DescriptionItem term="Created">
            <LocalTime value={webhook.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="edit-webhook">
            Edit
          </Button>
          <Button action={() => report(test)}>Send a test</Button>
          <Button popoverTarget="webhook-actions" aria-haspopup="menu">
            More
          </Button>
          <Menu id="webhook-actions" label="More">
            <MenuItem action={() => openDialog('replace-webhook-secret')}>
              Replace the secret
            </MenuItem>
            <MenuItem variant="danger" action={() => openDialog('delete-webhook')}>
              Delete
            </MenuItem>
          </Menu>
        </>
      }>
      <Panel title="Events">
        {webhook.events === null ? (
          <Text>All of them, also those that are added later.</Text>
        ) : (
          <CheckList>
            {webhook.events.map((kind) => (
              <li key={kind}>{toWords(kind)}</li>
            ))}
          </CheckList>
        )}
      </Panel>
      <FormDialog
        id="edit-webhook"
        side="end"
        title="Edit the webhook"
        submitLabel="Save"
        action={save}>
        <WebhookFields webhook={webhook} />
      </FormDialog>
      <ConfirmDialog
        id="replace-webhook-secret"
        title="Replace the secret?"
        confirmLabel="Replace"
        action={replaceSecret}>
        Calls are signed with both secrets for a day, so the server has time to get the new one.
      </ConfirmDialog>
      <SecretDialog
        title="The new secret"
        label="Secret"
        secret={secret}
        onClose={() => setSecret(undefined)}>
        Give it to the server. It is not shown again.
      </SecretDialog>
      <ConfirmDialog
        id="delete-webhook"
        title={`Delete ${webhook.name}?`}
        confirmLabel="Delete"
        action={remove}>
        It hears of nothing any more, and the calls that still wait are dropped. This cannot be
        undone.
      </ConfirmDialog>
    </ProfileLayout>
  )
}
