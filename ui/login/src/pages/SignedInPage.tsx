import { Page } from 'login:Page'
import { Person } from 'login:Person'

/**
 * Props for the SignedInPage component, as the server sends them.
 */
interface SignedInPageProps {
  readonly name: string
  readonly email: string
}

/**
 * Renders what someone sees who signed in with nowhere to go.
 */
export function SignedInPage({ name, email }: SignedInPageProps) {
  return (
    <Page
      media={<Person name={name} email={email} />}
      title="You are all set"
      description={`Signed in as ${email}`}
    />
  )
}
