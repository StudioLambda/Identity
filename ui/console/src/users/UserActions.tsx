'use client'

import { Button, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type User } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'

/**
 * Props for the UserActions component.
 */
interface UserActionsProps {
  readonly user: User
  readonly hasSessions: boolean
}

/**
 * Renders what ends the access of a user, from the mildest to the last.
 */
export function UserActions({ user, hasSessions }: UserActionsProps) {
  const { send, refresh } = useApi()
  const path = { user_id: user.id }

  async function endSessions() {
    await send('delete', '/users/{user_id}/sessions', { path })
    refresh()
  }

  async function setDisabled(disabled: boolean) {
    await send('patch', '/users/{user_id}', { path, body: { disabled } })
    refresh()
  }

  async function remove() {
    await send('delete', '/users/{user_id}', { path })
    toast(`${user.email} is deleted`, { status: 'success' })
    location.hash = 'users'
  }

  return (
    <>
      {hasSessions && (
        <Button command="show-modal" commandFor="end-sessions">
          Sign out everywhere
        </Button>
      )}
      {user.disabled ? (
        <Button action={() => report(() => setDisabled(false))}>Enable</Button>
      ) : (
        <Button command="show-modal" commandFor="disable-user">
          Disable
        </Button>
      )}
      <Button variant="danger" command="show-modal" commandFor="delete-user">
        Delete
      </Button>
      <ConfirmDialog
        id="end-sessions"
        title="Sign them out everywhere?"
        confirmLabel="Sign out"
        action={endSessions}>
        Every browser and app has to sign in again.
      </ConfirmDialog>
      <ConfirmDialog
        id="disable-user"
        title={`Disable ${user.email}?`}
        confirmLabel="Disable"
        action={() => setDisabled(true)}>
        They are signed out everywhere and cannot sign in until you enable them again.
      </ConfirmDialog>
      <ConfirmDialog
        id="delete-user"
        title={`Delete ${user.email}?`}
        confirmLabel="Delete"
        action={remove}>
        Their sessions, factors and memberships go too. This cannot be undone.
      </ConfirmDialog>
    </>
  )
}
