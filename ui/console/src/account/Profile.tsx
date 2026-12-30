'use client'

import { DescriptionItem, DescriptionList, InlineEdit, LocalTime } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type Account } from 'console:api/schema'

/**
 * Props for the Profile component.
 */
interface ProfileProps {
  readonly account: Account
}

/**
 * Renders who the person is. Only an administrator changes the address.
 */
export function Profile({ account }: ProfileProps) {
  const { send, refresh } = useApi()

  async function rename(name: string) {
    await send('patch', '/account', { body: { name } })
    refresh()
  }

  return (
    <DescriptionList>
      <DescriptionItem term="Name">
        <InlineEdit
          label="Name"
          value={account.name}
          placeholder="Add your name"
          maxLength={200}
          action={(name) => report(() => rename(name))}
        />
      </DescriptionItem>
      <DescriptionItem term="Email">{account.email}</DescriptionItem>
      <DescriptionItem term="Groups">
        {account.groups.length === 0 ? 'None' : account.groups.join(', ')}
      </DescriptionItem>
      <DescriptionItem term="Since">
        <LocalTime value={account.created_at} format={{ dateStyle: 'medium' }} />
      </DescriptionItem>
    </DescriptionList>
  )
}
