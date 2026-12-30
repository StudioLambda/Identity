'use client'

import { use } from 'react'
import { Item, Link, LocalTime, Table, TableRows } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { Pager } from 'console:components/Pager'
import { type Pages } from 'console:components/usePages'
import { UserState } from 'console:users/UserState'

/**
 * Props for the UserTable component.
 */
interface UserTableProps {
  readonly caption: string

  /**
   * Part of a name or an address, or an empty text for everyone.
   */
  readonly search: string

  readonly pages: Pages
}

/**
 * Renders a page of users.
 */
export function UserTable({ caption, search, pages }: UserTableProps) {
  const { get } = useApi()
  const { data: users, next } = use(get('/users', { query: { search, after: pages.after } }))

  const rows = users.map((user) => ({
    id: user.id,
    cells: (
      <>
        <th scope="row">
          <Link href={`#users/${user.id}`}>{user.email}</Link>
        </th>
        <td>{user.name}</td>
        <td>
          <UserState user={user} />
        </td>
        <td data-numeric>
          <LocalTime value={user.created_at} format={{ dateStyle: 'medium' }} />
        </td>
      </>
    ),
  }))

  return (
    <>
      <Table caption={caption} rows={rows}>
        <thead>
          <tr>
            <th scope="col">Email</th>
            <th scope="col">Name</th>
            <th scope="col">State</th>
            <th scope="col" data-numeric>
              Created
            </th>
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="Nobody found"
              description="Try fewer letters of the name or the address."
            />
          }
        />
      </Table>
      <Pager pages={pages} next={next} />
    </>
  )
}
