import { Mail } from 'lucide-react'
import { Button, Field, Input } from '@studiolambda/design'
import { Page } from 'login:Page'
import { PostForm } from 'login:PostForm'

/**
 * Props for the SignUpPage component, as the server sends them.
 */
interface SignUpPageProps {
  readonly error: string | null
  readonly csrf: string
  readonly email: string
  readonly return_to: string

  /**
   * The domains of the addresses that can have an account, or none when all
   * can.
   */
  readonly domains: readonly string[]
}

/**
 * Says which addresses can have an account.
 */
function toHint(domains: readonly string[]) {
  if (domains.length === 0) {
    return undefined
  }

  return `An address at ${new Intl.ListFormat('en', { type: 'disjunction' }).format(domains)}`
}

/**
 * Renders the form that asks for the address of a new account.
 */
export function SignUpPage({ error, csrf, email, return_to, domains }: SignUpPageProps) {
  return (
    <Page
      media={<Mail size={26} />}
      title="Create an account"
      description="We send you a link to finish it."
      error={error}>
      <PostForm action="/sign-up" hidden={{ csrf, return_to }}>
        <Field label="Email" name="email" hint={toHint(domains)}>
          <Input
            size="large"
            type="email"
            autoComplete="email"
            autoCapitalize="none"
            spellCheck={false}
            defaultValue={email}
            autoFocus
            required
          />
        </Field>
        <Button type="submit" variant="solid" size="large">
          Continue
        </Button>
      </PostForm>
    </Page>
  )
}
