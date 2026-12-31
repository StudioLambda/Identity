'use client'

import { use } from 'react'
import { LogIn } from 'lucide-react'
import {
  Badge,
  Button,
  CheckList,
  CodeBlock,
  DescriptionItem,
  LocalTime,
  Menu,
  MenuItem,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Provider } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { openDialog } from 'console:components/openDialog'
import { Panel } from 'console:components/Panel'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { type PageProps } from 'console:pages/pages'
import { ProviderFields } from 'console:providers/ProviderFields'
import { readProvider } from 'console:providers/readProvider'

/**
 * Says who gets in with a provider, one sentence for each way.
 */
function describeAccess({ creates_users, domains, trusts_email }: Provider) {
  return [
    'People who connected their account, or accept an invite with it',
    trusts_email && 'People whose verified address there is the one they have here',
    creates_users && domains.length === 0 && 'Anyone who can sign in there, with a new account',
    creates_users &&
      domains.length > 0 &&
      `Anyone with an address at ${domains.join(', ')}, with a new account`,
  ].filter((sentence) => sentence !== false)
}

/**
 * Renders a provider, and what can be done with it.
 */
export function ProviderPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const path = { provider_id: id }
  const provider = use(get('/providers/{provider_id}', { path }))

  async function save(data: FormData) {
    await send('patch', '/providers/{provider_id}', { path, body: readProvider(data) })
    refresh()
  }

  async function remove() {
    await send('delete', '/providers/{provider_id}', { path })
    toast(`${provider.name} is deleted`, { status: 'success' })
    location.hash = 'providers'
  }

  return (
    <ProfileLayout
      media={<LogIn size={26} />}
      title={provider.name}
      description={new URL(provider.issuer).host}
      badges={provider.creates_users ? <Badge size="small">Makes accounts</Badge> : undefined}
      facts={
        <>
          <DescriptionItem term="Client id">{provider.client_id}</DescriptionItem>
          <DescriptionItem term="Connected accounts">{provider.connections}</DescriptionItem>
          <DescriptionItem term="Created">
            <LocalTime value={provider.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="edit-provider">
            Edit
          </Button>
          <Button popoverTarget="provider-actions" aria-haspopup="menu">
            More
          </Button>
          <Menu id="provider-actions" label="More">
            <MenuItem variant="danger" action={() => openDialog('delete-provider')}>
              Delete
            </MenuItem>
          </Menu>
        </>
      }>
      <Panel
        title="Callback address"
        description={`Add it to the app that you registered at ${provider.name}. Nobody can sign in with it before.`}>
        <CodeBlock label="Callback address">{provider.callback_url}</CodeBlock>
      </Panel>
      <Panel title="Who gets in">
        <CheckList>
          {describeAccess(provider).map((sentence) => (
            <li key={sentence}>{sentence}</li>
          ))}
        </CheckList>
      </Panel>
      <FormDialog
        id="edit-provider"
        side="end"
        title="Edit the provider"
        submitLabel="Save"
        action={save}>
        <ProviderFields provider={provider} />
      </FormDialog>
      <ConfirmDialog
        id="delete-provider"
        title={`Delete ${provider.name}?`}
        confirmLabel="Delete"
        action={remove}>
        Nobody can sign in with it any more, and every account that is connected to it is forgotten.
        Whoever has no other way to sign in needs a new link from you. This cannot be undone.
      </ConfirmDialog>
    </ProfileLayout>
  )
}
