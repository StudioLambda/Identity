import { Button, Field, Input } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the CreateAccountPage component, as the server sends them.
 */
interface CreateAccountPageProps {
  readonly error: string | null
  readonly csrf: string

  /**
   * The address of the link that opened the page.
   */
  readonly action: string
  readonly email: string
  readonly name: string

  /**
   * The fewest characters that the password may have.
   */
  readonly minimum: number
}

/**
 * Renders the form that finishes an account, behind the link to its address.
 */
export function CreateAccountPage(props: CreateAccountPageProps) {
  const { error, csrf, action, email, name, minimum } = props

  return (
    <Page media={<Person />} title="Finish your account" description={`For ${email}`} error={error}>
      <PostForm action={action} hidden={{ csrf }}>
        <Field label="Name" name="name">
          <Input
            size="large"
            autoComplete="name"
            maxLength={200}
            defaultValue={name}
            autoFocus
            required
          />
        </Field>
        <Field label="Password" name="password" hint={`At least ${minimum} characters`}>
          <Input
            size="large"
            type="password"
            autoComplete="new-password"
            minLength={minimum}
            required
          />
        </Field>
        <Button type="submit" variant="solid" size="large">
          Create account
        </Button>
      </PostForm>
    </Page>
  )
}
