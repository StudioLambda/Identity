'use client'

import { Ban, LockOpen, LogOut, Trash2 } from 'lucide-react'
import { Button, Item, Section, Stack, toast } from '@studiolambda/design'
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
    <Section title="Access" titleSize="body">
      <Stack as="ul" gap="tiny">
        {hasSessions && (
          <Item
            as="li"
            flush
            media={<LogOut size={18} />}
            title="Sign out everywhere"
            description="Every browser and app has to sign in again."
            actions={
              <Button size="small" command="show-modal" commandFor="end-sessions">
                Sign out
              </Button>
            }
          />
        )}
        <Item
          as="li"
          flush
          media={user.disabled ? <LockOpen size={18} /> : <Ban size={18} />}
          title={user.disabled ? 'Enable' : 'Disable'}
          description={
            user.disabled
              ? 'They can sign in again.'
              : 'They cannot sign in until you enable them again.'
          }
          actions={
            user.disabled ? (
              <Button size="small" action={() => report(() => setDisabled(false))}>
                Enable
              </Button>
            ) : (
              <Button size="small" command="show-modal" commandFor="disable-user">
                Disable
              </Button>
            )
          }
        />
        <Item
          as="li"
          flush
          media={<Trash2 size={18} />}
          title="Delete"
          description="Everything of theirs goes too, for good."
          actions={
            <Button size="small" variant="danger" command="show-modal" commandFor="delete-user">
              Delete
            </Button>
          }
        />
      </Stack>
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
    </Section>
  )
}
