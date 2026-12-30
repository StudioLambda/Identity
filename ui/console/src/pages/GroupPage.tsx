'use client'

import { use } from 'react'
import { Pencil, Trash2, Users } from 'lucide-react'
import { Button, Field, Input, Item, Section, Stack, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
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
    <Section
      level={1}
      titleSize="heading"
      media={<Users size={26} />}
      title={group.name}
      description={isFixed ? 'Its members manage this Identity.' : undefined}
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="add-member">
          Add a member
        </Button>
      }>
      <Members groupId={id} groupName={group.name} />
      {!isFixed && (
        <Section title="Group" titleSize="body">
          <Stack as="ul" gap="tiny">
            <Item
              as="li"
              flush
              media={<Pencil size={18} />}
              title="Rename"
              description="Apps that look for the old name stop finding it."
              actions={
                <Button size="small" command="show-modal" commandFor="rename-group">
                  Rename
                </Button>
              }
            />
            <Item
              as="li"
              flush
              media={<Trash2 size={18} />}
              title="Delete"
              description="Its members stay as users."
              actions={
                <Button
                  size="small"
                  variant="danger"
                  command="show-modal"
                  commandFor="delete-group">
                  Delete
                </Button>
              }
            />
          </Stack>
        </Section>
      )}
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
    </Section>
  )
}
