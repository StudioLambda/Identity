'use client'

import { Combobox, Field, type ComboboxOption } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'

const query = { limit: 200 }

/**
 * Props for the PartyField component.
 */
interface PartyFieldProps {
  readonly label: string

  /**
   * Whether it finds groups too, which have things done to them and do none.
   */
  readonly hasGroups?: boolean

  /**
   * Called with the id of the one that was chosen, or an empty text.
   */
  readonly onChange: (id: string) => void
}

/**
 * Renders the choice of who or what is on one side of an event. What is
 * deleted is only in the events, so an id can be typed too.
 */
export function PartyField({ label, hasGroups = false, onChange }: PartyFieldProps) {
  const { get } = useApi()

  async function search(text: string) {
    const [users, clients, groups] = await Promise.all([
      get('/users', { query: { search: text, limit: 10 } }),
      get('/clients', { query }),
      hasGroups ? get('/groups', { query }) : { data: [] },
    ])

    const found: ComboboxOption[] = [
      ...users.data.map(({ id, name, email }) => ({
        value: id,
        label: name === '' ? email : name,
      })),
      ...[...clients.data, ...groups.data]
        .filter(({ name }) => name.toLowerCase().includes(text.toLowerCase()))
        .map(({ id, name }) => ({ value: id, label: name })),
    ]

    return found.length > 0 ? found : [{ value: text, label: `The id ${text}` }]
  }

  return (
    <Field label={label}>
      <Combobox placeholder="Name or email" searchAction={search} onChange={onChange} />
    </Field>
  )
}
