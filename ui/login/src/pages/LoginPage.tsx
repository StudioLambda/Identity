import { Button, Field, Input, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { PasskeyForm } from 'login:PasskeyForm'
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
}

/**
 * Renders the form for the address and the password.
 */
export function LoginPage({ error, csrf, email, return_to, has_passkeys }: LoginPageProps) {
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
        {has_passkeys && <PasskeyForm csrf={csrf} return_to={return_to} />}
      </Stack>
    </Page>
  )
}
