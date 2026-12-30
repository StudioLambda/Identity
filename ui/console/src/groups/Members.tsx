'use client'

import { use, ViewTransition } from 'react'
import { Button, Combobox, Field, Item, Link, Stack, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { PersonAvatar } from 'console:components/PersonAvatar'
import { Pager } from 'console:components/Pager'
import { usePages } from 'console:components/usePages'

/**
 * Props for the Members component.
 */
interface MembersProps {
  readonly groupId: string
  readonly groupName: string
}

/**
 * Renders the members of a group, and the form that adds one, which a button
 * opens as `add-member`.
 */
export function Members({ groupId, groupName }: MembersProps) {
  const { get, send, refresh } = useApi()
  const pages = usePages()
  const { data: members, next } = use(
    get('/groups/{group_id}/members', {
      path: { group_id: groupId },
      query: { after: pages.after },
    })
  )

  function change(method: 'put' | 'delete', userId: string) {
    return send(method, '/groups/{group_id}/members/{user_id}', {
      path: { group_id: groupId, user_id: userId },
    })
  }

  async function add(data: FormData) {
    await change('put', String(data.get('user')))
    refresh()
  }

  async function remove(userId: string) {
    await change('delete', userId)
    refresh()
  }

  async function search(text: string) {
    const { data: users } = await get('/users', { query: { search: text, limit: 10 } })

    return users.map(({ id, email }) => ({ value: id, label: email }))
  }

  return (
    <>
      {members.length === 0 && <Text tone="soft">Nobody is in it yet.</Text>}
      <Stack as="ul" gap="tiny">
        {members.map(({ id, name, email }) => (
          <ViewTransition key={id}>
            <Item
              as="li"
              flush
              media={<PersonAvatar person={{ id, name, email }} />}
              title={<Link href={`#users/${id}`}>{name === '' ? email : name}</Link>}
              description={name === '' ? undefined : email}
              actions={
                <>
                  <Button
                    size="small"
                    aria-label={`Remove ${email}`}
                    command="show-modal"
                    commandFor={`remove-${id}`}>
                    Remove
                  </Button>
                  <ConfirmDialog
                    id={`remove-${id}`}
                    title={`Remove ${email}?`}
                    confirmLabel="Remove"
                    action={() => remove(id)}>
                    They lose what {groupName} gives them, once their apps ask again.
                  </ConfirmDialog>
                </>
              }
            />
          </ViewTransition>
        ))}
      </Stack>
      <Pager pages={pages} next={next} />
      <FormDialog id="add-member" title="Add a member" submitLabel="Add" action={add}>
        <Field label="User" name="user" hint="Type part of a name or an address." required>
          <Combobox searchAction={search} emptyLabel="Nobody found" />
        </Field>
      </FormDialog>
    </>
  )
}
