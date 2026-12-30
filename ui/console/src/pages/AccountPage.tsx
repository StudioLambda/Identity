'use client'

import { use } from 'react'
import { Authenticator } from 'console:account/Authenticator'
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
  const account = use(get('/account', {}))

  return (
    <Profile account={account}>
      {account.needs_second_factor && <SecondFactorAlert account={account} />}
      <Password hasPassword={account.has_password} hasTotp={account.has_totp} />
      <Passkeys hasPassword={account.has_password} />
      <Authenticator account={account} />
      <OwnSessions />
    </Profile>
  )
}
