import { Button } from '@studiolambda/design'
import { Page } from 'login:Page'
import { Person } from 'login:Person'
import { PostForm } from 'login:PostForm'

/**
 * Props for the ConfirmEmailPage component, as the server sends them.
 */
interface ConfirmEmailPageProps {
  readonly csrf: string

  /**
   * The address of the link that opened the page.
   */
  readonly action: string

  /**
   * The name of whose account it is, which may be empty.
   */
  readonly name: string

  /**
   * The address to confirm.
   */
  readonly email: string
}

/**
 * Renders the button that makes an address the one of an account.
 */
export function ConfirmEmailPage({ csrf, action, name, email }: ConfirmEmailPageProps) {
  return (
    <Page
      media={<Person name={name} email={email} />}
      title="Confirm your address"
      description={name === '' ? email : `${email}, for the account of ${name}`}>
      <PostForm action={action} hidden={{ csrf }}>
        <Button type="submit" variant="solid" size="large">
          Confirm
        </Button>
      </PostForm>
    </Page>
  )
}
