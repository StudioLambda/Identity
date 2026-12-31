import { Button, Field, Input, Link, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { getPasskey, PasskeyForm } from 'login:PasskeyForm'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'
import { type ProviderLink, ProviderLinks } from 'login:ProviderLinks'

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

  /**
   * Whether people make accounts on their own here.
   */
  readonly can_sign_up: boolean

  /**
   * Whether an app wants a new login of somebody who is signed in.
   */
  readonly reauth: boolean
  readonly providers: readonly ProviderLink[]
}

/**
 * Renders the form for the address and the password.
 */
export function LoginPage(props: LoginPageProps) {
  const { error, csrf, email, return_to, has_passkeys, can_recover, can_sign_up, providers } = props
  const reauth = props.reauth ? '1' : ''
  const signUp = return_to === '' ? '/sign-up' : `/sign-up?${new URLSearchParams({ return_to })}`

  return (
    <Page media={<Person />} title="Welcome" description="Sign in to continue." error={error}>
      <Stack gap="medium">
        <PostForm action="/login" hidden={{ csrf, return_to, reauth }}>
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
          <PasskeyForm
            action="/login/passkey"
            csrf={csrf}
            return_to={return_to}
            reauth={reauth}
            ask={getPasskey}>
            Sign in with a passkey
          </PasskeyForm>
        )}
        <ProviderLinks providers={providers} />
        {(can_recover || can_sign_up) && (
          <Stack align="center" gap="small">
            {can_recover && <Link href="/forgot-password">Forgot your password?</Link>}
            {can_sign_up && <Link href={signUp}>Create an account</Link>}
          </Stack>
        )}
      </Stack>
    </Page>
  )
}
