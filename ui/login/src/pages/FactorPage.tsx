import { Smartphone } from 'lucide-react'
import { Button, Stack } from '@studiolambda/design'
import { createPasskey, getPasskey, PasskeyForm } from 'login:PasskeyForm'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the FactorPage component, as the server sends them.
 */
interface FactorPageProps {
  readonly name: string
  readonly email: string
  readonly error: string | null
  readonly csrf: string
  readonly return_to: string

  /**
   * Whether the person has a passkey, and only has to use it.
   */
  readonly has_passkey: boolean
  readonly can_add_passkey: boolean
}

/**
 * Renders what an app asks for when a password is not enough: the passkey
 * of the person, or for someone who has none, a first second factor.
 */
export function FactorPage(props: FactorPageProps) {
  const { name, email, error, csrf, return_to, has_passkey, can_add_passkey } = props
  const person = <Person name={name} email={email} />

  if (has_passkey) {
    return (
      <Page
        media={person}
        title="Use your passkey"
        description="This app needs more than your password. If you lost your passkey, ask whoever runs this for help."
        error={error}>
        <PasskeyForm action="/login/passkey" csrf={csrf} return_to={return_to} ask={getPasskey}>
          Use your passkey
        </PasskeyForm>
      </Page>
    )
  }

  return (
    <Page
      media={person}
      title="Protect your account"
      description="This app needs more than your password. Choose what you want to sign in with from now on."
      error={error}>
      <Stack gap="small">
        {can_add_passkey && (
          <PasskeyForm
            action="/login/factor/passkey"
            csrf={csrf}
            return_to={return_to}
            ask={createPasskey}>
            Your fingerprint or face
          </PasskeyForm>
        )}
        <PostForm action="/login/factor/app" hidden={{ csrf, return_to }}>
          <Button type="submit" size="large">
            <Smartphone size={18} />
            An authenticator app
          </Button>
        </PostForm>
      </Stack>
    </Page>
  )
}
