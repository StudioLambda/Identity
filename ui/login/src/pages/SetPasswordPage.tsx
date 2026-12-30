import { Button, Field, Input } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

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
}

/**
 * Renders the form behind an invite or a recovery link.
 */
export function SetPasswordPage(props: SetPasswordPageProps) {
  const { name, email, error, csrf, action, minimum } = props

  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Set your password"
      description={`For ${email}`}
      error={error}>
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
    </Page>
  )
}
