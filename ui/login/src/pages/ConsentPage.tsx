import { Button } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Permissions, type PermissionsProps } from 'login:Permissions'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the ConsentPage component, as the server sends them.
 */
interface ConsentPageProps extends PermissionsProps {
  readonly name: string
  readonly email: string
  readonly client: string
  readonly csrf: string
  readonly return_to: string
}

/**
 * Renders the question whether an app may have what it asks for.
 */
export function ConsentPage(props: ConsentPageProps) {
  const { name, email, client, scopes, api, api_scopes, csrf, return_to } = props

  return (
    <Page
      media={<Person name={name} email={email} />}
      title={`${client} wants to sign you in`}
      description={`As ${email}. It will be able to:`}>
      <Permissions scopes={scopes} api={api} api_scopes={api_scopes} />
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
