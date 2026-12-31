'use client'

import { use } from 'react'
import { Users } from 'lucide-react'
import { Button, Item, Link, Stack } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Client } from 'console:api/schema'
import { AccessFields } from 'console:clients/AccessFields'
import { readAccess } from 'console:clients/readAccess'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Says in words who can use a client.
 */
function describeAccess(groups: Client['groups']) {
  if (groups === null) {
    return 'Everyone who can sign in here.'
  }

  return groups.length === 0 ? 'Nobody, because it has no group.' : 'Only the members of:'
}

/**
 * Props for the ClientAccess component.
 */
interface ClientAccessProps {
  readonly client: Client
}

/**
 * Renders who can use a client, and the way to change it.
 */
export function ClientAccess({ client }: ClientAccessProps) {
  const { get, send, refresh } = useApi()
  const { data: all } = use(get('/groups', { query: { limit: 200 } }))
  const { id, groups } = client
  const names = new Map(all.map((group) => [group.id, group.name]))

  async function save(data: FormData) {
    await send('patch', '/clients/{client_id}', {
      path: { client_id: id },
      body: { groups: readAccess(data) },
    })
    refresh()
  }

  return (
    <Panel
      title="Who can use it"
      description={describeAccess(groups)}
      actions={
        <Button size="small" command="show-modal" commandFor="client-access">
          Change
        </Button>
      }>
      {groups !== null && groups.length > 0 && (
        <Stack as="ul" gap="tiny">
          {groups.map((group) => (
            <Item
              key={group}
              as="li"
              flush
              media={<Users size={18} />}
              title={<Link href={`#groups/${group}`}>{names.get(group) ?? group}</Link>}
            />
          ))}
        </Stack>
      )}
      <FormDialog id="client-access" title="Change who can use it" submitLabel="Save" action={save}>
        {/* The key starts the choice again from what was saved. */}
        <AccessFields key={groups?.join() ?? 'everyone'} groups={groups} />
      </FormDialog>
    </Panel>
  )
}
