'use client'

import { use } from 'react'
import { AppWindow, Server } from 'lucide-react'
import {
  Badge,
  Button,
  DescriptionItem,
  Field,
  Input,
  Item,
  Link,
  LocalTime,
  Menu,
  MenuItem,
  Select,
  Stack,
  Switch,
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
 * The grant of a client that calls other APIs for a person.
 */
const exchange = 'urn:ietf:params:oauth:grant-type:token-exchange'

/**
 * Renders an API with its scopes, and the apps that use it.
 */
export function ApiPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const path = { api_id: id }
  // Started together, so that they do not wait for each other.
  const reading = get('/apis/{api_id}', { path })
  const readingClients = get('/clients', { query: { registered: true, limit: 200 } })

  get('/groups', { query: { limit: 200 } })

  const api = use(reading)
  const { data: all } = use(readingClients)
  const names = new Set(api.scopes.map((scope) => scope.name))
  const speaker = all.find((client) => client.id === api.client_id)
  const clients = all.filter((client) => client.scopes.some((scope) => names.has(scope)))

  async function save(data: FormData) {
    const clientId = String(data.get('client_id'))

    await send('patch', '/apis/{api_id}', {
      path,
      body: {
        name: String(data.get('name')),
        client_id: clientId === '' ? null : clientId,
        allows_unregistered: data.has('allows_unregistered'),
      },
    })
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
      badges={api.allows_unregistered ? <Badge size="small">Open to other apps</Badge> : undefined}
      facts={
        <>
          <DescriptionItem term="Identifier">{api.identifier}</DescriptionItem>
          {api.client_id !== null && (
            <DescriptionItem term="Its own client">
              <Link href={`#clients/${encodeURIComponent(api.client_id)}`}>
                {speaker?.name ?? api.client_id}
              </Link>
            </DescriptionItem>
          )}
          <DescriptionItem term="Created">
            <LocalTime value={api.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="edit-api">
            Edit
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
      <FormDialog id="edit-api" title="Edit the API" submitLabel="Save" action={save}>
        <Field label="Name" name="name" hint="People see it when an app asks to use it." required>
          <Input autoComplete="off" maxLength={64} defaultValue={api.name} />
        </Field>
        <Field
          label="Its own client"
          name="client_id"
          hint="What it calls other APIs with, for the person who called it.">
          <Select defaultValue={api.client_id ?? ''}>
            <option value="">None</option>
            {all
              .filter((client) => client.grants.includes(exchange) || client.id === api.client_id)
              .map((client) => (
                <option key={client.id} value={client.id}>
                  {client.name}
                </option>
              ))}
          </Select>
        </Field>
        <Switch
          name="allows_unregistered"
          defaultChecked={api.allows_unregistered}
          hint="Apps that nobody registered, such as AI tools, may ask people for its scopes. The settings say which hosts they may come from.">
          Open to other apps
        </Switch>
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
