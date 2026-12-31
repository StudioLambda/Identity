'use client'

import { use } from 'react'
import { AppWindow } from 'lucide-react'
import { Badge, Item, Link, LocalTime, Section, Table, TableRows } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { hostOf } from 'console:clients/hostOf'
import { Pager } from 'console:components/Pager'
import { usePages } from 'console:components/usePages'

/**
 * Renders the apps that people signed in to and nobody registered. There are
 * none unless the settings accept them, and then it renders nothing.
 */
export function UnregisteredClients() {
  const { get } = useApi()
  const pages = usePages()
  const query = { registered: false, after: pages.after }
  const { data: clients, next } = use(get('/clients', { query }))

  if (clients.length === 0 && pages.isFirst) {
    return null
  }

  const rows = clients.map(({ id, name, groups, created_at }) => ({
    id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<AppWindow size={18} />}
            title={<Link href={`#clients/${encodeURIComponent(id)}`}>{hostOf(id)}</Link>}
          />
        </th>
        <td>{name}</td>
        <td>
          <LocalTime value={created_at} format={{ dateStyle: 'medium' }} />
        </td>
        <td>{groups?.length === 0 && <Badge size="small">Blocked</Badge>}</td>
      </>
    ),
  }))

  return (
    <Section
      level={2}
      title="Not registered"
      description="Apps that people signed in to with their own description. The name is only what they say.">
      <Table caption="Apps that nobody registered" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">From</th>
            <th scope="col">Calls itself</th>
            <th scope="col">Since</th>
            <th scope="col">Access</th>
          </tr>
        </thead>
        <TableRows />
      </Table>
      <Pager pages={pages} next={next} />
    </Section>
  )
}
