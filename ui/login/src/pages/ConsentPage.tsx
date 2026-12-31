import { Button, CheckList, Stack, Text } from '@studiolambda/design'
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

  /**
   * The name of the API that the app wants to use, or `null` for none.
   */
  readonly api: string | null

  /**
   * What the app will be able to do in that API, in words.
   */
  readonly api_scopes: readonly string[]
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
      {scopes.length > 0 && (
        <CheckList>
          {scopes.map((scope) => (
            <li key={scope}>{scope}</li>
          ))}
        </CheckList>
      )}
      {api !== null && (
        <Stack gap="small">
          <Text tone="soft">{`In ${api}:`}</Text>
          <CheckList>
            {api_scopes.length === 0 && <li>Know that it is you</li>}
            {api_scopes.map((scope) => (
              <li key={scope}>{scope}</li>
            ))}
          </CheckList>
        </Stack>
      )}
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
