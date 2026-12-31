'use client'

import { use } from 'react'
import { Tag } from 'lucide-react'
import {
  Badge,
  Button,
  Field,
  Input,
  Item,
  Section,
  Switch,
  Table,
  TableRows,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'

/**
 * Renders what this Identity keeps about people besides their name and
 * address, and the way to add more.
 */
export function AttributesPage() {
  const { get, send, refresh } = useApi()
  const { data: attributes } = use(get('/attributes', {}))

  async function create(data: FormData) {
    await send('post', '/attributes', {
      body: {
        name: String(data.get('name')).trim(),
        description: String(data.get('description')),
        with_profile: data.has('with_profile'),
      },
    })

    refresh()
  }

  async function describe(name: string, data: FormData) {
    await send('patch', '/attributes/{attribute_name}', {
      path: { attribute_name: name },
      body: { description: String(data.get('description')) },
    })

    refresh()
  }

  async function remove(name: string) {
    await send('delete', '/attributes/{attribute_name}', { path: { attribute_name: name } })
    toast(`${name} is deleted`, { status: 'success' })
    refresh()
  }

  const rows = attributes.map(({ name, description, with_profile }) => ({
    id: name,
    cells: (
      <>
        <th scope="row">
          <Item size="small" flush media={<Tag size={18} />} title={name} />
        </th>
        <td>{description}</td>
        <td>{with_profile && <Badge size="small">With the name</Badge>}</td>
        <td data-numeric>
          <Button
            size="small"
            aria-label={`Edit ${name}`}
            command="show-modal"
            commandFor={`edit-${name}`}>
            Edit
          </Button>{' '}
          <Button
            size="small"
            aria-label={`Delete ${name}`}
            command="show-modal"
            commandFor={`delete-${name}`}>
            Delete
          </Button>
        </td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Attributes"
      description="What you keep about people besides their name and address, such as a department. An app only sees what it may ask for."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-attribute">
          New attribute
        </Button>
      }>
      <Table caption="Attributes" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">What an app learns</th>
            <th scope="col">Shared</th>
            <th scope="col" data-numeric aria-label="Actions" />
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="No attributes yet"
              description="Add one, and give people a value on their own page."
            />
          }
        />
      </Table>
      {attributes.map(({ name, description }) => (
        <FormDialog
          key={name}
          id={`edit-${name}`}
          title={`Edit ${name}`}
          submitLabel="Save"
          action={(data) => describe(name, data)}>
          <Field label="What an app learns" name="description" required>
            <Input autoComplete="off" maxLength={256} defaultValue={description} />
          </Field>
        </FormDialog>
      ))}
      {attributes.map(({ name }) => (
        <ConfirmDialog
          key={name}
          id={`delete-${name}`}
          title={`Delete ${name}?`}
          confirmLabel="Delete"
          action={() => remove(name)}>
          Everyone loses their value, and no app gets it any more. This cannot be undone.
        </ConfirmDialog>
      ))}
      <FormDialog id="new-attribute" title="New attribute" submitLabel="Create" action={create}>
        <Field
          label="Name"
          name="name"
          hint="Tokens carry it, such as department. It cannot change later."
          required>
          <Input autoComplete="off" autoCapitalize="none" maxLength={64} />
        </Field>
        <Field
          label="What an app learns"
          name="description"
          hint="People read it when an app asks, such as See your department."
          required>
          <Input autoComplete="off" maxLength={256} />
        </Field>
        <Switch
          name="with_profile"
          hint="Every app that sees the name of a person sees this too, without asking again. It cannot change later.">
          Share it with the name
        </Switch>
      </FormDialog>
    </Section>
  )
}
