'use client'

import {
  DescriptionItem,
  DescriptionList,
  InlineEdit,
  LocalTime,
  Switch,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type User, type UserUpdate } from 'console:api/schema'
import { UserState } from 'console:users/UserState'

/**
 * Props for the UserProfile component.
 */
interface UserProfileProps {
  readonly user: User
}

/**
 * Renders who a user is. Each value is saved on its own.
 */
export function UserProfile({ user }: UserProfileProps) {
  const { send, refresh } = useApi()

  function save(body: UserUpdate) {
    return report(async function () {
      await send('patch', '/users/{user_id}', { path: { user_id: user.id }, body })
      refresh()
    })
  }

  return (
    <DescriptionList>
      <DescriptionItem term="State">
        <UserState user={user} />
      </DescriptionItem>
      <DescriptionItem term="Name">
        <InlineEdit
          label="Name"
          value={user.name}
          placeholder="Add a name"
          maxLength={200}
          action={(name) => save({ name })}
        />
      </DescriptionItem>
      <DescriptionItem term="Email">
        <InlineEdit
          label="Email"
          value={user.email}
          maxLength={254}
          action={(email) => save({ email })}
        />
      </DescriptionItem>
      <DescriptionItem term="Email verified">
        <Switch
          aria-label="Email verified"
          size="small"
          checked={user.email_verified}
          action={(email_verified) => save({ email_verified })}
        />
      </DescriptionItem>
      <DescriptionItem term="Created">
        <LocalTime value={user.created_at} />
      </DescriptionItem>
      <DescriptionItem term="Id">{user.id}</DescriptionItem>
    </DescriptionList>
  )
}
