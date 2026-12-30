'use client'

import { use, ViewTransition } from 'react'
import { Users } from 'lucide-react'
import { Button, Field, Item, Link, Select, Stack, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Props for the UserGroups component.
 */
interface UserGroupsProps {
  readonly userId: string
}

/**
 * Renders the groups of a user, and the way into and out of one.
 */
export function UserGroups({ userId }: UserGroupsProps) {
  const { get, send, refresh } = useApi()
  const query = { limit: 200 }
  const reading = get('/users/{user_id}/groups', { path: { user_id: userId }, query })
  const { data: all } = use(get('/groups', { query }))
  const { data: groups } = use(reading)
  const others = all.filter((group) => !groups.some(({ id }) => id === group.id))

  function change(method: 'put' | 'delete', groupId: string) {
    return send(method, '/groups/{group_id}/members/{user_id}', {
      path: { group_id: groupId, user_id: userId },
    })
  }

  async function add(data: FormData) {
    await change('put', String(data.get('group')))
    refresh()
  }

  async function leave(groupId: string) {
    await change('delete', groupId)
    refresh()
  }

  return (
    <Panel
      title="Groups"
      actions={
        others.length > 0 && (
          <Button size="small" command="show-modal" commandFor="add-group">
            Add to a group
          </Button>
        )
      }>
      {groups.length === 0 && <Text tone="soft">In no group.</Text>}
      <Stack as="ul" gap="tiny">
        {groups.map(({ id, name }) => (
          <ViewTransition key={id}>
            <Item
              as="li"
              flush
              media={<Users size={18} />}
              title={<Link href={`#groups/${id}`}>{name}</Link>}
              actions={
                <Button
                  size="small"
                  aria-label={`Remove from ${name}`}
                  action={() => report(() => leave(id))}>
                  Remove
                </Button>
              }
            />
          </ViewTransition>
        ))}
      </Stack>
      <FormDialog id="add-group" title="Add to a group" submitLabel="Add" action={add}>
        <Field label="Group" name="group">
          <Select>
            {others.map(({ id, name }) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
      </FormDialog>
    </Panel>
  )
}
