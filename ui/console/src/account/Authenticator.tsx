'use client'

import { useState } from 'react'
import { Button, Text, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Account, type TotpSetup } from 'console:api/schema'
import { AuthenticatorSetup } from 'console:account/AuthenticatorSetup'
import { Reauthentication, toReauthentication } from 'console:account/Reauthentication'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Props for the Authenticator component.
 */
interface AuthenticatorProps {
  readonly account: Account
}

/**
 * Renders whether a login asks for a code of an app, and the way to add or
 * remove that app.
 */
export function Authenticator({ account }: AuthenticatorProps) {
  const { send, refresh } = useApi()
  const [setup, setSetup] = useState<TotpSetup>()
  const { has_totp: hasTotp, recovery_codes_left: codesLeft } = account

  async function start(data: FormData) {
    setSetup(await send('post', '/account/totp', { body: toReauthentication(data) }))
  }

  async function remove(data: FormData) {
    await send('post', '/account/totp/remove', { body: toReauthentication(data) })
    toast('The app is removed', { status: 'success' })
    refresh()
  }

  function finish() {
    setSetup(undefined)
    refresh()
  }

  return (
    <Panel
      title="Authenticator app"
      description={
        hasTotp
          ? 'A login asks for a code of your app.'
          : 'Ask for a code of an app on your phone at each login.'
      }
      actions={
        setup === undefined && (
          <Button
            size="small"
            command="show-modal"
            commandFor={hasTotp ? 'remove-totp' : 'add-totp'}>
            {hasTotp ? 'Remove the app' : 'Add an app'}
          </Button>
        )
      }>
      {hasTotp && setup === undefined && (
        <Text tone="soft">
          {codesLeft === 1 ? '1 recovery code is' : `${codesLeft} recovery codes are`} left.
        </Text>
      )}
      {setup !== undefined && <AuthenticatorSetup setup={setup} onDone={finish} />}
      <FormDialog
        id="add-totp"
        title="Add an authenticator app"
        submitLabel="Continue"
        action={start}>
        <Text>You get a secret for your app next.</Text>
        <Reauthentication hasPassword={account.has_password} />
      </FormDialog>
      <FormDialog
        id="remove-totp"
        title="Remove the app?"
        submitLabel="Remove the app"
        action={remove}>
        <Text>A login then only asks for your password. The recovery codes stop working too.</Text>
        <Reauthentication hasPassword={account.has_password} />
      </FormDialog>
    </Panel>
  )
}
