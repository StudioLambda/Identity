'use client'

import { use, useState } from 'react'
import { LogIn } from 'lucide-react'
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
import { FormDialog } from 'console:components/FormDialog'
import { ProviderFields } from 'console:providers/ProviderFields'
import { readProvider } from 'console:providers/readProvider'
import { type Start, starts } from 'console:providers/starts'

/**
 * Renders the providers that people can sign in with, and the way to add one.
 */
export function ProvidersPage() {
  const { get, send } = useApi()
  const [chosen, setChosen] = useState<keyof typeof starts>('google')
  const { data: providers } = use(get('/providers', {}))
  const start: Start = starts[chosen]

  async function create(data: FormData) {
    const { id } = await send('post', '/providers', {
      body: {
        ...readProvider(data),
        client_secret: String(data.get('client_secret')),
        kind: start.kind,
        issuer: start.issuer ?? String(data.get('issuer')).trim(),
      },
    })

    // Its page has the address that the provider needs next.
    location.hash = `providers/${id}`
  }

  const rows = providers.map(({ id, name, issuer, connections, creates_users }) => ({
    id,
    cells: (
      <>
        <th scope="row">
          <Item
            size="small"
            flush
            media={<LogIn size={18} />}
            title={<Link href={`#providers/${id}`}>{name}</Link>}
          />
        </th>
        <td>{new URL(issuer).host}</td>
        <td>{connections}</td>
        <td>{creates_users && <Badge size="small">Makes accounts</Badge>}</td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Providers"
      description="Where people have an account already, to sign in here with it."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-provider">
          New provider
        </Button>
      }>
      <Table caption="Providers" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Address</th>
            <th scope="col">Connected accounts</th>
            <th scope="col">New people</th>
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="No providers yet"
              description="Add one to let people sign in with Google, GitHub or your own."
            />
          }
        />
      </Table>
      <FormDialog
        id="new-provider"
        side="end"
        title="New provider"
        submitLabel="Create"
        action={create}>
        <Field
          label="Provider"
          name="start"
          hint="Register an app there first, to get the id and the secret. The address that it returns to comes next.">
          <RadioGroup>
            {Object.entries(starts).map(([value, { label }]) => (
              <Radio
                key={value}
                name="start"
                value={value}
                size="small"
                checked={chosen === value}
                onChange={() => setChosen(value as keyof typeof starts)}>
                {label}
              </Radio>
            ))}
          </RadioGroup>
        </Field>
        {start.issuer === undefined && (
          <Field label="Issuer" name="issuer" hint="Such as https://login.example.com." required>
            <Input type="url" autoComplete="off" />
          </Field>
        )}
        {/* The key gives each choice its own name to start with. */}
        <ProviderFields key={chosen} name={start.name} />
      </FormDialog>
    </Section>
  )
}
