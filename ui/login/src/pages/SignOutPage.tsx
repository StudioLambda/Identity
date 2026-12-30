import { Button } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the SignOutPage component, as the server sends them.
 */
interface SignOutPageProps {
  readonly name: string
  readonly email: string
  readonly csrf: string
  readonly client_id: string
  readonly post_logout_redirect_uri: string
  readonly state: string
}

/**
 * Renders the question whether to sign out, for a request that does not prove
 * which login it means.
 */
export function SignOutPage({ name, email, ...hidden }: SignOutPageProps) {
  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Sign out?"
      description={`You are signed in as ${email}`}>
      <PostForm action="/oauth/logout" hidden={hidden}>
        <Button type="submit" name="confirm" value="yes" variant="solid" size="large">
          Sign out
        </Button>
      </PostForm>
    </Page>
  )
}
