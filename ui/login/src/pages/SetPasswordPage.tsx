import { Button, Field, Input, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'
import { type ProviderLink, ProviderLinks } from 'login:ProviderLinks'

/**
 * Props for the SetPasswordPage component, as the server sends them.
 */
interface SetPasswordPageProps {
  readonly name: string
  readonly email: string
  readonly error: string | null
  readonly csrf: string

  /**
   * The address of the link that opened the page.
   */
  readonly action: string

  /**
   * The fewest characters that the password may have.
   */
  readonly minimum: number

  /**
   * The providers that can take the place of a password. Only an invite has
   * them.
   */
  readonly providers: readonly ProviderLink[]
}

/**
 * Renders the form behind an invite or a recovery link.
 */
export function SetPasswordPage(props: SetPasswordPageProps) {
  const { name, email, error, csrf, action, minimum, providers } = props

  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Set your password"
      description={`For ${email}`}
      error={error}>
      <Stack gap="medium">
        <PostForm action={action} hidden={{ csrf }}>
          <Field label="New password" name="password" hint={`At least ${minimum} characters`}>
            <Input
              size="large"
              type="password"
              autoComplete="new-password"
              minLength={minimum}
              autoFocus
              required
            />
          </Field>
          <Button type="submit" variant="solid" size="large">
            Set password
          </Button>
        </PostForm>
        <ProviderLinks providers={providers} />
      </Stack>
    </Page>
  )
}
