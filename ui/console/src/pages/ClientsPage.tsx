'use client'

import { use, useState } from 'react'
import { AppWindow } from 'lucide-react'
import {
  Badge,
  Button,
  Field,
  Input,
  Item,
  Link,
  Radio,
  RadioGroup,
  Section,
  Table,
  TableRows,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type ClientCreated, type ClientKind } from 'console:api/schema'
import { AccessFields } from 'console:clients/AccessFields'
import { ClientFields } from 'console:clients/ClientFields'
import { readAccess } from 'console:clients/readAccess'
import { readClient } from 'console:clients/readClient'
import { kinds } from 'console:clients/terms'
import { UnregisteredClients } from 'console:clients/UnregisteredClients'
import { FormDialog } from 'console:components/FormDialog'
import { Pager } from 'console:components/Pager'
import { SecretDialog } from 'console:components/SecretDialog'
import { usePages } from 'console:components/usePages'

/**
 * Renders the apps that sign people in here, and the way to add one.
 */
export function ClientsPage() {
  const { get, send, refresh } = useApi()
  const pages = usePages()
  const [created, setCreated] = useState<ClientCreated>()
  const query = { registered: true, after: pages.after }
  const reading = get('/clients', { query })

  // Started together, so that they do not wait for each other.
  get('/clients', { query: { registered: false } })

  const { data: clients, next } = use(reading)

  async function create(data: FormData) {
    const id = String(data.get('id')).trim()
    const answer = await send('post', '/clients', {
      body: {
        ...readClient(data),
        groups: readAccess(data),
        kind: data.get('kind') as ClientKind,
        ...(id !== '' && { id }),
      },
    })

    // A public client has no secret to show.
    if (answer.secret === null) {
      location.hash = `clients/${encodeURIComponent(answer.client.id)}`

      return
    }

    setCreated(answer)
    refresh()
  }

  const rows = clients.map(({ id, name, kind, trusted }) => ({
    id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<AppWindow size={18} />}
            title={<Link href={`#clients/${encodeURIComponent(id)}`}>{name}</Link>}
          />
        </th>
        <td>{id}</td>
        <td>{kind === 'public' ? 'Public' : 'Confidential'}</td>
        <td>{trusted && <Badge size="small">Trusted</Badge>}</td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Clients"
      description="The apps that sign people in here."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-client">
          New client
        </Button>
      }>
      <Table caption="Clients" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Id</th>
            <th scope="col">Kind</th>
            <th scope="col">Trust</th>
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="No clients yet"
              description="Add the first app that signs people in."
            />
          }
        />
      </Table>
      <Pager pages={pages} next={next} />
      <UnregisteredClients />
      <FormDialog
        id="new-client"
        side="end"
        title="New client"
        submitLabel="Create"
        action={create}>
        <Field label="Kind" name="kind" hint="It cannot change later.">
          <RadioGroup>
            {Object.entries(kinds).map(([kind, meaning]) => (
              <Radio
                key={kind}
                name="kind"
                value={kind}
                size="small"
                defaultChecked={kind === 'confidential'}>
                {meaning}
              </Radio>
            ))}
          </RadioGroup>
        </Field>
        <Field label="Id" name="id" hint="Leave it empty to get one. It cannot change later.">
          <Input autoComplete="off" maxLength={64} />
        </Field>
        <ClientFields />
        {/* The key starts the choice again for the next one. */}
        <AccessFields key={created?.client.id} />
      </FormDialog>
      <SecretDialog
        title={`${created?.client.name ?? 'The client'} is ready`}
        label="Secret"
        secret={created?.secret ?? undefined}
        onClose={() => setCreated(undefined)}>
        Give this secret to the app. It is not shown again.
      </SecretDialog>
    </Section>
  )
}
