'use client'

import { use, useState } from 'react'
import { Button, Dialog, LocalTime, Text, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type Link, type User } from 'console:api/schema'
import { SecretDialog } from 'console:components/SecretDialog'

/**
 * Props for the UserLink component.
 */
interface UserLinkProps {
  readonly user: User
}

/**
 * Renders the button that makes a link to set a password: an invite for
 * someone who has none, and a recovery for someone who forgot theirs. Where
 * the deployment sends email, it asks first who delivers the link.
 */
export function UserLink({ user }: UserLinkProps) {
  const { get, send } = useApi()
  const { can_send_email } = use(get('/instance', {}))
  const [link, setLink] = useState<Link>()
  const purpose = user.has_password ? 'recovery' : 'invite'

  const isInvite = purpose === 'invite'
  const name = isInvite ? 'Invite' : 'Reset password'

  function issue(send_email: boolean) {
    return send('post', '/users/{user_id}/links', {
      path: { user_id: user.id },
      body: { purpose, send: send_email },
    })
  }

  async function show() {
    setLink(await issue(false))
  }

  async function email() {
    await issue(true)
    toast(`Sent to ${user.email}`, { status: 'success' })
  }

  return (
    <>
      {can_send_email ? (
        <Button disabled={user.disabled} command="show-modal" commandFor="send-link">
          {name}
        </Button>
      ) : (
        <Button disabled={user.disabled} action={() => report(show)}>
          {name}
        </Button>
      )}
      <Dialog
        id="send-link"
        size="small"
        title={isInvite ? 'Invite them?' : 'Reset their password?'}
        actions={
          <>
            <Button action={() => report(show)} command="close" commandFor="send-link">
              Show a link
            </Button>
            <Button
              variant="solid"
              action={() => report(email)}
              command="close"
              commandFor="send-link">
              Send email
            </Button>
          </>
        }>
        <Text>
          {user.email} gets a link that sets a password, once. You can also get the link here and
          give it to them yourself.
        </Text>
      </Dialog>
      <SecretDialog
        title="Give them this link"
        label="Link"
        secret={link?.url ?? undefined}
        onClose={() => setLink(undefined)}>
        It sets a password, once. It is not shown again, and earlier links stop working.
        {link !== undefined && (
          <>
            {' '}
            It ends on <LocalTime value={link.expires_at} />.
          </>
        )}
      </SecretDialog>
    </>
  )
}
