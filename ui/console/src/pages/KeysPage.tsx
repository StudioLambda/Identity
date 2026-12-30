'use client'

import { use } from 'react'
import { Badge, Button, LocalTime, Section, Table, TableRows, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Key } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'

/**
 * What each state of a key means.
 */
const states: Readonly<Record<Key['state'], string>> = {
  next: 'Signs soon',
  active: 'Signs',
  retired: 'Only verifies',
}

/**
 * Renders the keys that sign the tokens, and the way to replace them.
 */
export function KeysPage() {
  const { get, send, refresh } = useApi()
  const { data: keys } = use(get('/keys', {}))

  async function rotate() {
    await send('post', '/keys/rotate', {})
    toast('New keys are published', {
      status: 'success',
      description: 'They sign in a few minutes, once every app had time to read them.',
    })
    refresh()
  }

  const rows = keys.map(({ id, algorithm, state, created_at }) => ({
    id,
    cells: (
      <>
        <th scope="row">{id}</th>
        <td>{algorithm}</td>
        <td>
          <Badge size="small" variant={state === 'active' ? 'solid' : 'soft'}>
            {states[state]}
          </Badge>
        </td>
        <td data-numeric>
          <LocalTime value={created_at} />
        </td>
      </>
    ),
  }))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Signing keys"
      description="They sign every token. Identity replaces them on a schedule."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="rotate-keys">
          Rotate now
        </Button>
      }>
      <Table caption="Signing keys" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">Id</th>
            <th scope="col">Algorithm</th>
            <th scope="col">State</th>
            <th scope="col" data-numeric>
              Created
            </th>
          </tr>
        </thead>
        <TableRows />
      </Table>
      <ConfirmDialog
        id="rotate-keys"
        title="Rotate the signing keys?"
        confirmLabel="Rotate"
        action={rotate}>
        Nobody is signed out: the old keys keep verifying the tokens that they signed.
      </ConfirmDialog>
    </Section>
  )
}
