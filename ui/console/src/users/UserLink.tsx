'use client'

import { useState } from 'react'
import { Button, LocalTime } from '@studiolambda/design'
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
 * someone who has none, and a recovery for someone who forgot theirs.
 */
export function UserLink({ user }: UserLinkProps) {
  const { send } = useApi()
  const [link, setLink] = useState<Link>()
  const purpose = user.has_password ? 'recovery' : 'invite'

  async function issue() {
    setLink(
      await send('post', '/users/{user_id}/links', {
        path: { user_id: user.id },
        body: { purpose },
      })
    )
  }

  return (
    <>
      <Button variant="solid" disabled={user.disabled} action={() => report(issue)}>
        {purpose === 'invite' ? 'Invite' : 'Reset password'}
      </Button>
      <SecretDialog
        title="Give them this link"
        label="Link"
        secret={link?.url}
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
