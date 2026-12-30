'use client'

import { use } from 'react'
import { Users } from 'lucide-react'
import {
  Button,
  DescriptionItem,
  Field,
  Input,
  LocalTime,
  Menu,
  MenuItem,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { openDialog } from 'console:components/openDialog'
import { Panel } from 'console:components/Panel'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { Members } from 'console:groups/Members'
import { type PageProps } from 'console:pages/pages'

/**
 * The group whose members manage this Identity. The API keeps its name.
 */
const admins = 'admins'

/**
 * Renders a group with its members.
 */
export function GroupPage({ id }: PageProps) {
  const { get, send, refresh } = useApi()
  const path = { group_id: id }
  const group = use(get('/groups/{group_id}', { path }))
  const isFixed = group.name === admins

  async function rename(data: FormData) {
    await send('patch', '/groups/{group_id}', { path, body: { name: String(data.get('name')) } })
    refresh()
  }

  async function remove() {
    await send('delete', '/groups/{group_id}', { path })
    toast(`${group.name} is deleted`, { status: 'success' })
    location.hash = 'groups'
  }

  return (
    <ProfileLayout
      media={<Users size={26} />}
      title={group.name}
      description={isFixed ? 'Its members manage this Identity.' : undefined}
      facts={
        <>
          <DescriptionItem term="Created">
            <LocalTime value={group.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
          <DescriptionItem term="Id">{group.id}</DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="add-member">
            Add a member
          </Button>
          {!isFixed && (
            <>
              <Button popoverTarget="group-actions" aria-haspopup="menu">
                More
              </Button>
              <Menu id="group-actions" label="More">
                <MenuItem action={() => openDialog('rename-group')}>Rename</MenuItem>
                <MenuItem variant="danger" action={() => openDialog('delete-group')}>
                  Delete
                </MenuItem>
              </Menu>
            </>
          )}
        </>
      }>
      <Panel title="Members">
        <Members groupId={id} groupName={group.name} />
      </Panel>
      <FormDialog id="rename-group" title="Rename the group" submitLabel="Rename" action={rename}>
        <Field
          label="Name"
          name="name"
          hint="Apps that look for the old name stop finding it."
          required>
          <Input autoComplete="off" defaultValue={group.name} />
        </Field>
      </FormDialog>
      <ConfirmDialog
        id="delete-group"
        title={`Delete ${group.name}?`}
        confirmLabel="Delete"
        action={remove}>
        Its members stay as users. This cannot be undone.
      </ConfirmDialog>
    </ProfileLayout>
  )
}
