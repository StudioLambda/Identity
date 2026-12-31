import { Mail } from 'lucide-react'
import { Button, Field, Input } from '@studiolambda/design'
import { Page } from 'login:Page'
import { PostForm } from 'login:PostForm'

/**
 * Props for the ForgotPasswordPage component, as the server sends them.
 */
interface ForgotPasswordPageProps {
  readonly csrf: string
}

/**
 * Renders the form that has a link sent, to set a new password.
 */
export function ForgotPasswordPage({ csrf }: ForgotPasswordPageProps) {
  return (
    <Page
      media={<Mail size={26} />}
      title="Forgot your password?"
      description="Get a link by email to set a new one.">
      <PostForm action="/forgot-password" hidden={{ csrf }}>
        <Field label="Email" name="email">
          <Input
            size="large"
            type="email"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            autoFocus
            required
          />
        </Field>
        <Button type="submit" variant="solid" size="large">
          Send the link
        </Button>
      </PostForm>
    </Page>
  )
}
