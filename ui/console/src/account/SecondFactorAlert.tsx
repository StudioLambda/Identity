'use client'

import { use } from 'react'
import { Alert, Button } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Account } from 'console:api/schema'

/**
 * Props for the SecondFactorAlert component.
 */
interface SecondFactorAlertProps {
  readonly account: Account
}

/**
 * Says why an administrator cannot manage yet, on the page where they add
 * their first second factor. One who has a factor already, and signed in
 * without it, has to sign in again.
 */
export function SecondFactorAlert({ account }: SecondFactorAlertProps) {
  const { get, session } = useApi()
  const { data: passkeys } = use(get('/account/passkeys', {}))

  if (account.has_totp || passkeys.length > 0) {
    return (
      <Alert
        status="warning"
        title="Sign in with your second factor"
        actions={<Button onClick={session.signOut}>Sign out</Button>}>
        You signed in with your password alone. To manage Identity, sign out and use your{' '}
        {account.has_totp ? 'authenticator app' : 'passkey'}.
      </Alert>
    )
  }

  return (
    <Alert status="warning" title="Add a second factor to manage Identity">
      Administrators need more than a password. Add a passkey or an authenticator app below, and you
      can go on at once.
    </Alert>
  )
}
