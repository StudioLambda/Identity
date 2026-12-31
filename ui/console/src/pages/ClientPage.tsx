'use client'

import { use } from 'react'
import { AppWindow, Globe } from 'lucide-react'
import {
  Badge,
  Button,
  CheckList,
  DescriptionItem,
  Grid,
  Item,
  LocalTime,
  Menu,
  MenuItem,
  Stack,
  Text,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ClientAccess } from 'console:clients/ClientAccess'
import { ClientFields } from 'console:clients/ClientFields'
import { hostOf } from 'console:clients/hostOf'
import { readClient } from 'console:clients/readClient'
import { ReplaceSecret } from 'console:clients/ReplaceSecret'
import { describeScope, grants, kinds } from 'console:clients/terms'
import { report } from 'console:api/attempt'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { openDialog } from 'console:components/openDialog'
import { Panel } from 'console:components/Panel'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { type PageProps } from 'console:pages/pages'

/**
 * Props for the AddressList component.
 */
interface AddressListProps {
  readonly title: string
  readonly addresses: readonly string[]
}

function AddressList({ title, addresses }: AddressListProps) {
  return (
    <Stack gap="small">
      <Text size="small" tone="soft">
        {title}
      </Text>
      {addresses.length === 0 ? (
        <Text size="small">None</Text>
      ) : (
        <Stack as="ul" gap="tiny">
          {addresses.map((address) => (
            <Item key={address} as="li" flush media={<Globe size={18} />} title={address} />
          ))}
        </Stack>
      )}
    </Stack>
  )
}

/**
 * Props for the AbilityList component.
 */
interface AbilityListProps {
  readonly title: string
  readonly abilities: readonly string[]
}

function AbilityList({ title, abilities }: AbilityListProps) {
  return (
    <Stack gap="small">
      <Text size="small" tone="soft">
        {title}
      </Text>
      {abilities.length === 0 ? (
        <Text size="small">Nothing</Text>
      ) : (
        <CheckList>
          {abilities.map((ability) => (
            <li key={ability}>{ability}</li>
          ))}
        </CheckList>
      )}
    </Stack>
  )
}

/**
 * Renders a client, and what can be done with it.
 */
export function ClientPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const path = { client_id: id }
  const reading = get('/clients/{client_id}', { path })

  // Started together, so that they do not wait for each other.
  get('/groups', { query: { limit: 200 } })

  const readingApis = get('/apis', { query: { limit: 200 } })
  const readingAttributes = get('/attributes', {})
  const client = use(reading)
  const { data: apis } = use(readingApis)
  const { data: attributes } = use(readingAttributes)

  const isBlocked = !client.registered && client.groups?.length === 0

  async function save(data: FormData) {
    await send('patch', '/clients/{client_id}', { path, body: readClient(data) })
    refresh()
  }

  async function block(groups: string[] | null) {
    await send('patch', '/clients/{client_id}', { path, body: { groups } })
    refresh()
  }

  async function endOldSecret() {
    await send('delete', '/clients/{client_id}/old-secret', { path })
    refresh()
  }

  async function remove() {
    await send('delete', '/clients/{client_id}', { path })
    toast(`${client.name} is deleted`, { status: 'success' })
    location.hash = 'clients'
  }

  return (
    <ProfileLayout
      media={<AppWindow size={26} />}
      title={client.name}
      description={
        client.registered
          ? kinds[client.kind]
          : `Nobody registered it. ${hostOf(client.id)} says what it is.`
      }
      badges={
        <>
          {client.trusted && <Badge size="small">Trusted</Badge>}
          {isBlocked && <Badge size="small">Blocked</Badge>}
        </>
      }
      facts={
        <>
          <DescriptionItem term="Client id">{client.id}</DescriptionItem>
          <DescriptionItem term="Signature of its tokens">
            {client.signing_algorithm}
          </DescriptionItem>
          {client.old_secret_expires_at !== null && (
            <DescriptionItem term="The old secret works until">
              <LocalTime value={client.old_secret_expires_at} />
            </DescriptionItem>
          )}
          <DescriptionItem term="Created">
            <LocalTime value={client.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <>
          {client.registered && (
            <Button variant="solid" command="show-modal" commandFor="edit-client">
              Edit
            </Button>
          )}
          <Button popoverTarget="client-actions" aria-haspopup="menu">
            More
          </Button>
          <Menu id="client-actions" label="More">
            {client.kind === 'confidential' && (
              <MenuItem action={() => openDialog('replace-secret')}>Replace the secret</MenuItem>
            )}
            {client.old_secret_expires_at !== null && (
              <MenuItem action={() => report(endOldSecret)}>End the old secret</MenuItem>
            )}
            {!client.registered && (
              <MenuItem action={() => report(() => block(isBlocked ? null : []))}>
                {isBlocked ? 'Let everyone use it' : 'Block'}
              </MenuItem>
            )}
            <MenuItem variant="danger" action={() => openDialog('delete-client')}>
              Delete
            </MenuItem>
          </Menu>
        </>
      }>
      <Panel title="Addresses" description="The only places it may send people to.">
        <AddressList title="After they sign in" addresses={client.redirect_uris} />
        <AddressList title="After they sign out" addresses={client.post_logout_redirect_uris} />
        {client.backchannel_logout_uri !== null && (
          <AddressList
            title="Told when somebody is signed out"
            addresses={[client.backchannel_logout_uri]}
          />
        )}
      </Panel>
      <ClientAccess client={client} />
      <Panel
        title="Permissions"
        description={
          client.trusted
            ? 'It is trusted, so people are not asked.'
            : 'People are asked before it gets anything.'
        }>
        <Grid columns={{ base: 1, medium: 2 }} gap="large">
          <AbilityList title="It can" abilities={client.grants.map((grant) => grants[grant])} />
          <AbilityList
            title="It may ask for"
            abilities={client.scopes.map((scope) => describeScope(scope, apis, attributes))}
          />
        </Grid>
      </Panel>
      {client.registered && (
        <FormDialog
          id="edit-client"
          side="end"
          title="Edit the client"
          submitLabel="Save"
          action={save}>
          <ClientFields client={client} />
        </FormDialog>
      )}
      <ReplaceSecret clientId={client.id} />
      <ConfirmDialog
        id="delete-client"
        title={`Delete ${client.name}?`}
        confirmLabel="Delete"
        action={remove}>
        {client.registered
          ? 'Nobody can sign in to it any more, and its tokens stop working. This cannot be undone.'
          : 'Its tokens stop working. It comes back when somebody signs in to it again. To keep it out, block it.'}
      </ConfirmDialog>
    </ProfileLayout>
  )
}
