'use client'

import { useState } from 'react'
import { Box, Button, Field, Input, Section } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { FormDialog } from 'console:components/FormDialog'
import { SearchField } from 'console:components/SearchField'
import { usePages } from 'console:components/usePages'
import { UserTable } from 'console:users/UserTable'

/**
 * Renders the people who can sign in, and the way to add one.
 */
export function UsersPage() {
  const { send } = useApi()
  const [search, setSearch] = useState('')
  const pages = usePages()

  async function create(data: FormData) {
    const { id } = await send('post', '/users', {
      body: { email: String(data.get('email')), name: String(data.get('name')) },
    })

    location.hash = `users/${id}`
  }

  function onSearch(text: string) {
    setSearch(text)
    pages.restart()
  }

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Users"
      description="The people who sign in here."
      gap="huge"
      actions={
        <Button variant="solid" command="show-modal" commandFor="new-user">
          New user
        </Button>
      }>
      <Box size="small">
        <SearchField label="Search by name or email" onSearch={onSearch} />
      </Box>
      <UserTable caption="Users" search={search} pages={pages} />
      <FormDialog id="new-user" title="New user" submitLabel="Create" action={create}>
        <Field label="Email" name="email" hint="What they sign in with." required>
          <Input type="email" autoComplete="off" maxLength={254} />
        </Field>
        <Field label="Name" name="name">
          <Input autoComplete="off" maxLength={200} />
        </Field>
      </FormDialog>
    </Section>
  )
}
