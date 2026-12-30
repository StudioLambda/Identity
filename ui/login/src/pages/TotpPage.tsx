import { useState } from 'react'
import { Button, CodeInput, Field, Input } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the TotpPage component, as the server sends them.
 */
interface TotpPageProps {
  readonly name: string
  readonly email: string
  readonly error: string | null
  readonly csrf: string
  readonly return_to: string
}

/**
 * Renders the form for the second factor: a code of the app, or for someone
 * without their phone, a recovery code.
 */
export function TotpPage({ name, email, error, csrf, return_to }: TotpPageProps) {
  const [isRecovery, setIsRecovery] = useState(false)

  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Enter your code"
      description={
        isRecovery ? 'Use one of the codes you saved.' : 'Your authenticator app shows it.'
      }
      error={error}>
      <PostForm action="/login/totp" hidden={{ csrf, return_to }}>
        {isRecovery ? (
          <Field key="recovery" label="Recovery code" name="code">
            <Input
              size="large"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              autoFocus
              required
            />
          </Field>
        ) : (
          <CodeInput key="app" name="code" aria-label="Code" autoFocus required />
        )}
        <Button type="submit" variant="solid" size="large">
          Sign in
        </Button>
        <Button variant="bare" size="large" onClick={() => setIsRecovery(!isRecovery)}>
          {isRecovery ? 'Use the app' : 'Use a recovery code'}
        </Button>
      </PostForm>
    </Page>
  )
}
