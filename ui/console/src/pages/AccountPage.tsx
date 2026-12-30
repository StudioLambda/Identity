'use client'

import { use } from 'react'
import { Section } from '@studiolambda/design'
import { Authenticator } from 'console:account/Authenticator'
import { OwnSessions } from 'console:account/OwnSessions'
import { Password } from 'console:account/Password'
import { Profile } from 'console:account/Profile'
import { useApi } from 'console:api/ApiContext'

/**
 * Renders what people do for themselves.
 */
export function AccountPage() {
  const { get } = useApi()
  const account = use(get('/account', {}))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Account"
      description="Who you are here, and how you sign in."
      gap="huge">
      <Profile account={account} />
      <Password hasPassword={account.has_password} hasTotp={account.has_totp} />
      <Authenticator account={account} />
      <OwnSessions />
    </Section>
  )
}
