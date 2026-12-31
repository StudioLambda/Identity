'use client'

import { use } from 'react'
import { Button, Field, Input, toast } from '@studiolambda/design'
import { Reauthentication, toReauthentication } from 'console:account/Reauthentication'
import { useApi } from 'console:api/ApiContext'
import { type Account } from 'console:api/schema'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Props for the EmailAddress component.
 */
interface EmailAddressProps {
  readonly account: Account
}

/**
 * Renders the address of the person, and the way to confirm it or to move to
 * another one. Both send a link to the address.
 */
export function EmailAddress({ account }: EmailAddressProps) {
  const { get, send } = useApi()
  const { can_send_email } = use(get('/instance', {}))
  const canChange = account.can_change_email
  const canConfirm = can_send_email && !account.email_verified
  const label = canConfirm ? 'Confirm address' : 'Change address'

  async function change(data: FormData) {
    await send('post', '/account/email', {
      body: { email: String(data.get('email')), ...toReauthentication(data) },
    })
    toast('Look at your email', {
      status: 'success',
      description: 'Open the link in it to confirm the address.',
    })
  }

  return (
    <Panel
      title="Email"
      description={`${account.email} is ${account.email_verified ? 'confirmed' : 'not confirmed yet'}.`}
      actions={
        (canChange || canConfirm) && (
          <Button size="small" command="show-modal" commandFor="change-email">
            {label}
          </Button>
        )
      }>
      <FormDialog id="change-email" title={label} submitLabel="Send the link" action={change}>
        <Field
          label="Email"
          name="email"
          hint="We send a link there. Another address signs you out of every other browser."
          required>
          <Input
            type="email"
            autoComplete="email"
            maxLength={254}
            defaultValue={account.email}
            readOnly={!canChange}
          />
        </Field>
        <Reauthentication hasPassword={account.has_password} />
      </FormDialog>
    </Panel>
  )
}
