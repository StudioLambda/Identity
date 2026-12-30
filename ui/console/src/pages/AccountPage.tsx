'use client'

import { use } from 'react'
import { Section } from '@studiolambda/design'
import { Authenticator } from 'console:account/Authenticator'
import { OwnSessions } from 'console:account/OwnSessions'
import { Passkeys } from 'console:account/Passkeys'
import { Password } from 'console:account/Password'
import { Profile } from 'console:account/Profile'
import { useApi } from 'console:api/ApiContext'
import { PersonAvatar } from 'console:components/PersonAvatar'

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
      media={<PersonAvatar person={account} size="large" />}
      title={account.name === '' ? account.email : account.name}
      description={account.name === '' ? undefined : account.email}
      gap="huge">
      <Profile account={account} />
      <Password hasPassword={account.has_password} hasTotp={account.has_totp} />
      <Passkeys hasPassword={account.has_password} />
      <Authenticator account={account} />
      <OwnSessions />
    </Section>
  )
}
