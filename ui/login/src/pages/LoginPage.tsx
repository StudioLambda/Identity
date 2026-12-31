import { Button, Field, Input, Link, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { getPasskey, PasskeyForm } from 'login:PasskeyForm'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the LoginPage component, as the server sends them.
 */
interface LoginPageProps {
  readonly error: string | null
  readonly csrf: string
  readonly email: string
  readonly return_to: string
  readonly has_passkeys: boolean

  /**
   * Whether a link to set a new password can be sent by email.
   */
  readonly can_recover: boolean
}

/**
 * Renders the form for the address and the password.
 */
export function LoginPage(props: LoginPageProps) {
  const { error, csrf, email, return_to, has_passkeys, can_recover } = props

  return (
    <Page media={<Person />} title="Welcome" description="Sign in to continue." error={error}>
      <Stack gap="medium">
        <PostForm action="/login" hidden={{ csrf, return_to }}>
          <Field label="Email" name="email">
            <Input
              size="large"
              type="email"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              defaultValue={email}
              autoFocus={email === ''}
              required
            />
          </Field>
          <Field label="Password" name="password">
            <Input
              size="large"
              type="password"
              autoComplete="current-password"
              autoFocus={email !== ''}
              required
            />
          </Field>
          <Button type="submit" variant="solid" size="large">
            Sign in
          </Button>
        </PostForm>
        {has_passkeys && (
          <PasskeyForm action="/login/passkey" csrf={csrf} return_to={return_to} ask={getPasskey}>
            Sign in with a passkey
          </PasskeyForm>
        )}
        {can_recover && (
          <Stack align="center">
            <Link href="/forgot-password">Forgot your password?</Link>
          </Stack>
        )}
      </Stack>
    </Page>
  )
}
