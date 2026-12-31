import { Button, CodeInput } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the DevicePage component, as the server sends them.
 */
interface DevicePageProps {
  readonly name: string
  readonly email: string
  readonly error: string | null
  readonly csrf: string

  /**
   * The code of the link that the person followed, or an empty text.
   */
  readonly user_code: string
}

/**
 * Renders the form for the code that a device shows. A code that came with
 * a link is filled in, and the person compares it.
 */
export function DevicePage({ name, email, error, csrf, user_code }: DevicePageProps) {
  const isFilled = user_code !== '' && error === null

  return (
    <Page
      media={<Person name={name} email={email} />}
      title={isFilled ? 'Is this the code?' : 'Sign in on a device'}
      description={
        isFilled
          ? 'Go on only if your device shows the same one.'
          : 'Enter the code that your device shows.'
      }
      error={error}>
      <PostForm action="/device" hidden={{ csrf }}>
        <CodeInput
          name="user_code"
          length={8}
          characters="any"
          autoCapitalize="characters"
          defaultValue={user_code.replace('-', '')}
          aria-label="Code"
          autoFocus
          required
        />
        <Button type="submit" variant="solid" size="large">
          Continue
        </Button>
      </PostForm>
    </Page>
  )
}
