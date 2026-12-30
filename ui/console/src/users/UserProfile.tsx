'use client'

import { type ReactNode } from 'react'
import { Button, DescriptionItem, Field, Input, LocalTime, Switch } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type User } from 'console:api/schema'
import { FormDialog } from 'console:components/FormDialog'
import { PersonAvatar } from 'console:components/PersonAvatar'
import { ProfileLayout } from 'console:components/ProfileLayout'
import { UserActions } from 'console:users/UserActions'
import { UserLink } from 'console:users/UserLink'
import { UserState } from 'console:users/UserState'

/**
 * Props for the UserProfile component.
 */
interface UserProfileProps {
  readonly user: User
  readonly hasSessions: boolean

  /**
   * What belongs to the user.
   */
  readonly children: ReactNode
}

/**
 * Renders who a user is and what can be done with them, beside what belongs
 * to them.
 */
export function UserProfile({ user, hasSessions, children }: UserProfileProps) {
  const { send, refresh } = useApi()

  async function save(data: FormData) {
    await send('patch', '/users/{user_id}', {
      path: { user_id: user.id },
      body: {
        name: String(data.get('name')),
        email: String(data.get('email')),
        email_verified: data.has('email_verified'),
      },
    })

    refresh()
  }

  return (
    <ProfileLayout
      media={<PersonAvatar person={user} size="large" />}
      title={user.name === '' ? user.email : user.name}
      description={user.name === '' ? undefined : user.email}
      badges={<UserState user={user} />}
      facts={
        <>
          <DescriptionItem term="Email address">
            {user.email_verified ? 'Verified' : 'Not verified'}
          </DescriptionItem>
          <DescriptionItem term="Created">
            <LocalTime value={user.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
          <DescriptionItem term="Id">{user.id}</DescriptionItem>
        </>
      }
      actions={
        <>
          <Button variant="solid" command="show-modal" commandFor="edit-user">
            Edit
          </Button>
          <UserLink user={user} />
          <UserActions user={user} hasSessions={hasSessions} />
        </>
      }>
      {children}
      <FormDialog id="edit-user" side="end" title="Edit the user" submitLabel="Save" action={save}>
        <Field label="Name" name="name">
          <Input autoComplete="off" maxLength={200} defaultValue={user.name} />
        </Field>
        <Field label="Email" name="email" required>
          <Input type="email" autoComplete="off" maxLength={254} defaultValue={user.email} />
        </Field>
        <Switch name="email_verified" defaultChecked={user.email_verified}>
          Email verified
        </Switch>
      </FormDialog>
    </ProfileLayout>
  )
}
