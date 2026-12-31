'use client'

import { useState } from 'react'
import { Field, Select } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { FormDialog } from 'console:components/FormDialog'
import { SecretDialog } from 'console:components/SecretDialog'

/**
 * How long the old secret can go on working, in seconds.
 */
const times: Readonly<Record<string, string>> = {
  0: 'At once, because it may have leaked',
  3600: 'In an hour',
  86400: 'In a day',
  604800: 'In a week',
}

/**
 * Props for the ReplaceSecret component.
 */
interface ReplaceSecretProps {
  /**
   * The id of the client.
   */
  readonly clientId: string
}

/**
 * Renders the dialog `replace-secret`, which gives a client a new secret
 * and then shows it once.
 */
export function ReplaceSecret({ clientId }: ReplaceSecretProps) {
  const { send, refresh } = useApi()
  const [secret, setSecret] = useState<string>()

  async function replace(data: FormData) {
    const answer = await send('post', '/clients/{client_id}/secret', {
      path: { client_id: clientId },
      body: { keep_old_for: Number(data.get('keep_old_for')) },
    })

    setSecret(answer.secret)
    refresh()
  }

  return (
    <>
      <FormDialog
        id="replace-secret"
        title="Replace the secret"
        submitLabel="Replace"
        action={replace}>
        <Field
          label="The old one stops working"
          name="keep_old_for"
          hint="Until then both work, so the app has time to get the new one.">
          <Select defaultValue="3600">
            {Object.entries(times).map(([seconds, meaning]) => (
              <option key={seconds} value={seconds}>
                {meaning}
              </option>
            ))}
          </Select>
        </Field>
      </FormDialog>
      <SecretDialog
        title="The new secret"
        label="Secret"
        secret={secret}
        onClose={() => setSecret(undefined)}>
        Give it to the app. It is not shown again.
      </SecretDialog>
    </>
  )
}
