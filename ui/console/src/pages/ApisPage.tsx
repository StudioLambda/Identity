'use client'

import { use } from 'react'
import { Server } from 'lucide-react'
import { Button, Field, Input, Item, Link, Section, Table, TableRows } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { FormDialog } from 'console:components/FormDialog'
import { Pager } from 'console:components/Pager'
import { usePages } from 'console:components/usePages'

/**
 * Renders the APIs that take tokens from here, and the way to add one.
 */
export function ApisPage() {
  const { get, send } = useApi()
  const pages = usePages()
  const { data: apis, next } = use(get('/apis', { query: { after: pages.after } }))

  async function create(data: FormData) {
    const { id } = await send('post', '/apis', {
      body: {
        name: String(data.get('name')),
        identifier: String(data.get('identifier')).trim(),
      },
    })

    location.hash = `apis/${id}`
  }

  const rows = apis.map(({ id, name, identifier, scopes }) => ({
    id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<Server size={18} />}
            title={<Link href={`#apis/${id}`}>{name}</Link>}
          />
        </th>
        <td>{identifier}</td>
        <td data-numeric>{scopes.length}</td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="APIs"
      description="Your own services. An app gets a token for one of them, with only the scopes it may use there."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-api">
          New API
        </Button>
      }>
      <Table caption="APIs" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Identifier</th>
            <th scope="col" data-numeric>
              Scopes
            </th>
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="No APIs yet"
              description="Add a service that should only take tokens made for it."
            />
          }
        />
      </Table>
      <Pager pages={pages} next={next} />
      <FormDialog id="new-api" title="New API" submitLabel="Create" action={create}>
        <Field label="Name" name="name" hint="People see it when an app asks to use it." required>
          <Input autoComplete="off" maxLength={64} />
        </Field>
        <Field
          label="Identifier"
          name="identifier"
          hint="Usually its address. Its tokens carry it, and it cannot change later."
          required>
          <Input type="url" autoComplete="off" placeholder="https://orders.example.com" />
        </Field>
      </FormDialog>
    </Section>
  )
}
