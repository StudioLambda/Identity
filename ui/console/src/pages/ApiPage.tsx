'use client'

import { use } from 'react'
import { AppWindow, Server } from 'lucide-react'
import {
  Button,
  DescriptionItem,
  Field,
  Input,
  Item,
  Link,
  LocalTime,
  Menu,
  MenuItem,
  Stack,
  Text,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ApiScopes } from 'console:apis/ApiScopes'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { openDialog } from 'console:components/openDialog'
import { Panel } from 'console:components/Panel'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { type PageProps } from 'console:pages/pages'

/**
 * Renders an API with its scopes, and the apps that use it.
 */
export function ApiPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const path = { api_id: id }
  // Started together, so that they do not wait for each other.
  const reading = get('/apis/{api_id}', { path })
  const readingClients = get('/clients', { query: { limit: 200 } })

  get('/groups', { query: { limit: 200 } })

  const api = use(reading)
  const { data: all } = use(readingClients)
  const names = new Set(api.scopes.map((scope) => scope.name))
  const clients = all.filter((client) => client.scopes.some((scope) => names.has(scope)))

  async function rename(data: FormData) {
    await send('patch', '/apis/{api_id}', { path, body: { name: String(data.get('name')) } })
    refresh()
  }

  async function remove() {
    await send('delete', '/apis/{api_id}', { path })
    toast(`${api.name} is deleted`, { status: 'success' })
    location.hash = 'apis'
  }

  return (
    <ProfileLayout
      media={<Server size={26} />}
      title={api.name}
      facts={
        <>
          <DescriptionItem term="Identifier">{api.identifier}</DescriptionItem>
          <DescriptionItem term="Created">
            <LocalTime value={api.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="rename-api">
            Rename
          </Button>
          <Button popoverTarget="api-actions" aria-haspopup="menu">
            More
          </Button>
          <Menu id="api-actions" label="More">
            <MenuItem variant="danger" action={() => openDialog('delete-api')}>
              Delete
            </MenuItem>
          </Menu>
        </>
      }>
      <ApiScopes api={api} clients={clients} />
      <Panel title="Clients" description="The apps that may ask for one of its scopes.">
        {clients.length === 0 && (
          <Text tone="soft">No app uses it. Choose its scopes when you edit a client.</Text>
        )}
        <Stack as="ul" gap="tiny">
          {clients.map((client) => (
            <Item
              key={client.id}
              as="li"
              flush
              media={<AppWindow size={18} />}
              title={<Link href={`#clients/${encodeURIComponent(client.id)}`}>{client.name}</Link>}
            />
          ))}
        </Stack>
      </Panel>
      <FormDialog id="rename-api" title="Rename the API" submitLabel="Rename" action={rename}>
        <Field label="Name" name="name" hint="People see it when an app asks to use it." required>
          <Input autoComplete="off" maxLength={64} defaultValue={api.name} />
        </Field>
      </FormDialog>
      <ConfirmDialog
        id="delete-api"
        title={`Delete ${api.name}?`}
        confirmLabel="Delete"
        action={remove}>
        {clients.length > 0 &&
          `${clients.map((client) => client.name).join(', ')} can no longer use it. `}
        Its scopes go with it, and so does every login that is for it. This cannot be undone.
      </ConfirmDialog>
    </ProfileLayout>
  )
}
