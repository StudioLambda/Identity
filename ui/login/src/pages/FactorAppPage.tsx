import { Button, CodeBlock, CodeInput, Link, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the FactorAppPage component, as the server sends them.
 */
interface FactorAppPageProps {
  readonly name: string
  readonly email: string
  readonly error: string | null
  readonly csrf: string
  readonly return_to: string
  readonly secret: string

  /**
   * The secret as an address that opens an app on this device.
   */
  readonly uri: string
}

/**
 * Renders the secret for a new authenticator app, and asks for the first
 * code it shows.
 */
export function FactorAppPage(props: FactorAppPageProps) {
  const { name, email, error, csrf, return_to, secret, uri } = props

  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Add your authenticator app"
      description="Type this secret into the app on your phone, and then the code it shows."
      error={error}>
      <PostForm action="/login/factor/app/confirm" hidden={{ csrf, return_to }}>
        <CodeBlock label="Secret">{secret}</CodeBlock>
        <CodeInput name="code" aria-label="Code" required />
        <Button type="submit" variant="solid" size="large">
          Continue
        </Button>
        <Stack align="center">
          <Link href={uri}>Open it in an app on this device</Link>
        </Stack>
      </PostForm>
    </Page>
  )
}
