'use client'

import { use, useState } from 'react'
import { AppWindow, RotateCw, Trash2 } from 'lucide-react'
import {
  Button,
  DescriptionItem,
  DescriptionList,
  Item,
  LocalTime,
  Section,
  Stack,
  Text,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ClientFields } from 'console:clients/ClientFields'
import { readClient } from 'console:clients/readClient'
import { grants, kinds, scopes } from 'console:clients/terms'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { SecretDialog } from 'console:components/SecretDialog'
import { type PageProps } from 'console:pages/pages'

/**
 * Props for the Lines component.
 */
interface LinesProps {
  readonly lines: readonly string[]
}

function Lines({ lines }: LinesProps) {
  if (lines.length === 0) {
    return 'None'
  }

  return (
    <Stack gap="small">
      {lines.map((line) => (
        <Text key={line} as="span" size="small">
          {line}
        </Text>
      ))}
    </Stack>
  )
}

/**
 * Renders a client, and what can be done with it.
 */
export function ClientPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const [secret, setSecret] = useState<string>()
  const path = { client_id: id }
  const client = use(get('/clients/{client_id}', { path }))

  async function save(data: FormData) {
    await send('patch', '/clients/{client_id}', { path, body: readClient(data) })
    refresh()
  }

  async function rotate() {
    const answer = await send('post', '/clients/{client_id}/secret', { path })

    setSecret(answer.secret)
  }

  async function remove() {
    await send('delete', '/clients/{client_id}', { path })
    toast(`${client.name} is deleted`, { status: 'success' })
    location.hash = 'clients'
  }

  return (
    <Section
      level={1}
      titleSize="heading"
      media={<AppWindow size={26} />}
      title={client.name}
      description={kinds[client.kind]}
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="edit-client">
          Edit
        </Button>
      }>
      <DescriptionList>
        <DescriptionItem term="Id">{client.id}</DescriptionItem>
        <DescriptionItem term="Redirect addresses">
          <Lines lines={client.redirect_uris} />
        </DescriptionItem>
        <DescriptionItem term="Addresses after a logout">
          <Lines lines={client.post_logout_redirect_uris} />
        </DescriptionItem>
        <DescriptionItem term="What it can do">
          <Lines lines={client.grants.map((grant) => grants[grant])} />
        </DescriptionItem>
        <DescriptionItem term="What it may ask for">
          <Lines lines={client.scopes.map((scope) => scopes[scope])} />
        </DescriptionItem>
        <DescriptionItem term="Signature of its tokens">{client.signing_algorithm}</DescriptionItem>
        <DescriptionItem term="Trusted">
          {client.trusted ? 'Yes, people are not asked' : 'No, people are asked first'}
        </DescriptionItem>
        <DescriptionItem term="Created">
          <LocalTime value={client.created_at} />
        </DescriptionItem>
      </DescriptionList>
      <Section title="Access" titleSize="body">
        <Stack as="ul" gap="tiny">
          {client.kind === 'confidential' && (
            <Item
              as="li"
              flush
              media={<RotateCw size={18} />}
              title="Replace the secret"
              description="The old one stops working at once."
              actions={
                <Button size="small" command="show-modal" commandFor="rotate-secret">
                  Replace
                </Button>
              }
            />
          )}
          <Item
            as="li"
            flush
            media={<Trash2 size={18} />}
            title="Delete"
            description="Nobody can sign in to it any more."
            actions={
              <Button size="small" variant="danger" command="show-modal" commandFor="delete-client">
                Delete
              </Button>
            }
          />
        </Stack>
      </Section>
      <FormDialog
        id="edit-client"
        side="end"
        title="Edit the client"
        submitLabel="Save"
        action={save}>
        <ClientFields client={client} />
      </FormDialog>
      <ConfirmDialog
        id="rotate-secret"
        title="Replace the secret?"
        confirmLabel="Replace"
        action={rotate}>
        The old one stops working at once, so the app is out until it has the new one.
      </ConfirmDialog>
      <SecretDialog
        title="The new secret"
        label="Secret"
        secret={secret}
        onClose={() => setSecret(undefined)}>
        Give it to the app. It is not shown again.
      </SecretDialog>
      <ConfirmDialog
        id="delete-client"
        title={`Delete ${client.name}?`}
        confirmLabel="Delete"
        action={remove}>
        Nobody can sign in to it any more, and its tokens stop working. This cannot be undone.
      </ConfirmDialog>
    </Section>
  )
}
