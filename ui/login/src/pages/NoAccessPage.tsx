import { Button, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'

/**
 * Props for the NoAccessPage component, as the server sends them.
 */
interface NoAccessPageProps {
  readonly name: string
  readonly email: string
  readonly client: string

  /**
   * The address that takes the person back to the app, without a login.
   */
  readonly back: string

  /**
   * The address of the login page, to come back as somebody else.
   */
  readonly switch: string
}

/**
 * Renders that a person may not use an app, and the two ways to go on.
 */
export function NoAccessPage({
  name,
  email,
  client,
  back,
  switch: switchAccount,
}: NoAccessPageProps) {
  return (
    <Page
      media={<Person name={name} email={email} />}
      title={`You cannot use ${client}`}
      description={`${email} has no access to it. Ask whoever runs it to let you in.`}>
      <Stack gap="small">
        <Button href={back} variant="solid" size="large">
          Go back to {client}
        </Button>
        <Button href={switchAccount} size="large">
          Sign in as somebody else
        </Button>
      </Stack>
    </Page>
  )
}
