import { Button, CheckList } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the ConsentPage component, as the server sends them.
 */
interface ConsentPageProps {
  readonly name: string
  readonly email: string
  readonly client: string

  /**
   * What the app will be able to do, in words.
   */
  readonly scopes: readonly string[]
  readonly csrf: string
  readonly return_to: string
}

/**
 * Renders the question whether an app may have what it asks for.
 */
export function ConsentPage({ name, email, client, scopes, csrf, return_to }: ConsentPageProps) {
  return (
    <Page
      media={<Person name={name} email={email} />}
      title={`${client} wants to sign you in`}
      description={`As ${email}. It will be able to:`}>
      <CheckList>
        {scopes.map((scope) => (
          <li key={scope}>{scope}</li>
        ))}
      </CheckList>
      <PostForm action="/consent" hidden={{ csrf, return_to }} gap="small">
        <Button type="submit" name="decision" value="approve" variant="solid" size="large">
          Allow
        </Button>
        <Button type="submit" name="decision" value="deny" size="large">
          Deny
        </Button>
      </PostForm>
    </Page>
  )
}
