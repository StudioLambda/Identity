'use client'

import { use } from 'react'
import { Users } from 'lucide-react'
import {
  Button,
  Field,
  Input,
  Item,
  Link,
  LocalTime,
  Section,
  Table,
  TableRows,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { FormDialog } from 'console:components/FormDialog'
import { Pager } from 'console:components/Pager'
import { usePages } from 'console:components/usePages'

/**
 * Renders the groups, and the way to add one.
 */
export function GroupsPage() {
  const { get, send } = useApi()
  const pages = usePages()
  const { data: groups, next } = use(get('/groups', { query: { after: pages.after } }))

  async function create(data: FormData) {
    const { id } = await send('post', '/groups', { body: { name: String(data.get('name')) } })

    location.hash = `groups/${id}`
  }

  const rows = groups.map(({ id, name, created_at }) => ({
    id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<Users size={18} />}
            title={<Link href={`#groups/${id}`}>{name}</Link>}
          />
        </th>
        <td data-numeric>
          <LocalTime value={created_at} format={{ dateStyle: 'medium' }} />
        </td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Groups"
      description="Apps read them from the groups claim. The members of admins manage this Identity."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-group">
          New group
        </Button>
      }>
      <Table caption="Groups" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col" data-numeric>
              Created
            </th>
          </tr>
        </thead>
        <TableRows />
      </Table>
      <Pager pages={pages} next={next} />
      <FormDialog id="new-group" title="New group" submitLabel="Create" action={create}>
        <Field label="Name" name="name" required>
          <Input autoComplete="off" />
        </Field>
      </FormDialog>
    </Section>
  )
}
