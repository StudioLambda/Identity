import { Alert, Button } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Permissions, type PermissionsProps } from 'login:Permissions'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the DeviceConfirmPage component, as the server sends them.
 */
interface DeviceConfirmPageProps extends PermissionsProps {
  readonly name: string
  readonly email: string
  readonly client: string

  /**
   * The network address that the device asked from, or an empty text.
   */
  readonly address: string
  readonly csrf: string
  readonly user_code: string
}

/**
 * Renders the question whether a device may sign in as the person. Somebody
 * else may have sent them the code, so it says what to look out for.
 */
export function DeviceConfirmPage(props: DeviceConfirmPageProps) {
  const { name, email, client, address, scopes, api, api_scopes, csrf, user_code } = props
  // It stays in one piece at the end of a line.
  const code = user_code.replace('-', '\u2011')
  const place = address === '' ? '' : ` It asked from ${address}.`

  return (
    <Page
      media={<Person name={name} email={email} />}
      title={`Sign in to ${client}?`}
      description={`The device with the code ${code} will be signed in as ${email}. It will be able to:`}>
      <Permissions scopes={scopes} api={api} api_scopes={api_scopes} />
      <Alert status="warning">
        {`Allow it only if you started this yourself.${place} Nobody should ever send you a code.`}
      </Alert>
      <PostForm action="/device/decide" hidden={{ csrf, user_code }} gap="small">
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
