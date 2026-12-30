'use client'

import { useActionState, useState } from 'react'
import {
  Alert,
  Box,
  Button,
  CodeBlock,
  Field,
  Form,
  Input,
  Link,
  Stack,
  Text,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { attempt, type FormErrors } from 'console:api/attempt'
import { type TotpSetup } from 'console:api/schema'

const noErrors: FormErrors = {}

/**
 * Props for the AuthenticatorSetup component.
 */
interface AuthenticatorSetupProps {
  readonly setup: TotpSetup
  readonly onDone: () => void
}

/**
 * Renders the secret for the app, asks for a first code to prove that it
 * works, and then shows the recovery codes, which are never shown again.
 */
export function AuthenticatorSetup({ setup, onDone }: AuthenticatorSetupProps) {
  const { send } = useApi()
  const [codes, setCodes] = useState<readonly string[]>()

  const [errors, confirm] = useActionState(
    (_: FormErrors, data: FormData) =>
      attempt(async function () {
        const code = String(data.get('code')).replaceAll(' ', '')
        const answer = await send('post', '/account/totp/confirm', { body: { code } })

        setCodes(answer.recovery_codes)
      }),
    noErrors
  )

  if (codes !== undefined) {
    return (
      <Stack gap="large" align="start">
        <Alert status="success" title="Your app works">
          Keep these recovery codes somewhere safe. Each one replaces a code of the app once, and
          they are not shown again.
        </Alert>
        <CodeBlock label="Recovery codes">{codes.join('\n')}</CodeBlock>
        <Button variant="solid" onClick={onDone}>
          I have saved them
        </Button>
      </Stack>
    )
  }

  return (
    <Box size="medium">
      <Form action={confirm} errors={errors}>
        <Stack gap="large" align="start">
          <Text>
            <Link href={setup.otpauth_uri}>Open it in an app on this device</Link>, or type the
            secret into the app on your phone.
          </Text>
          <CodeBlock label="Secret">{setup.secret}</CodeBlock>
          {errors.form !== undefined && <Alert status="error">{errors.form}</Alert>}
          <Field label="Code that the app shows" name="code" required>
            <Input inputMode="numeric" autoComplete="one-time-code" />
          </Field>
          <Button type="submit" variant="solid">
            Confirm
          </Button>
        </Stack>
      </Form>
    </Box>
  )
}
