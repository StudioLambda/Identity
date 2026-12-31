'use client'

import { use } from 'react'
import { Authenticator } from 'console:account/Authenticator'
import { Connections } from 'console:account/Connections'
import { EmailAddress } from 'console:account/EmailAddress'
import { OwnConsents } from 'console:account/OwnConsents'
import { OwnSessions } from 'console:account/OwnSessions'
import { Passkeys } from 'console:account/Passkeys'
import { Password } from 'console:account/Password'
import { Profile } from 'console:account/Profile'
import { SecondFactorAlert } from 'console:account/SecondFactorAlert'
import { useApi } from 'console:api/ApiContext'

/**
 * Renders what people do for themselves.
 */
export function AccountPage() {
  const { get } = useApi()
  // Started together, so that they do not wait for each other.
  const reading = get('/account', {})

  get('/instance', {})

  const account = use(reading)

  return (
    <Profile account={account}>
      {account.needs_second_factor && <SecondFactorAlert account={account} />}
      <EmailAddress account={account} />
      <Password hasPassword={account.has_password} hasTotp={account.has_totp} />
      <Passkeys hasPassword={account.has_password} />
      <Authenticator account={account} />
      <OwnConsents />
      <Connections hasPassword={account.has_password} />
      <OwnSessions />
    </Profile>
  )
}
