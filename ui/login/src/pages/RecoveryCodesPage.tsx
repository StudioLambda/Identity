import { ShieldCheck } from 'lucide-react'
import { Button, CodeBlock, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'

/**
 * Props for the RecoveryCodesPage component, as the server sends them.
 */
interface RecoveryCodesPageProps {
  readonly codes: readonly string[]

  /**
   * Where the person was going.
   */
  readonly next: string
}

/**
 * Renders the recovery codes of a new authenticator app, which are never
 * shown again.
 */
export function RecoveryCodesPage({ codes, next }: RecoveryCodesPageProps) {
  return (
    <Page
      media={<ShieldCheck size={32} />}
      title="Save your recovery codes"
      description="Each one signs you in once without your phone. They are not shown again.">
      <Stack>
        <CodeBlock label="Recovery codes">{codes.join('\n')}</CodeBlock>
        <Button href={next} variant="solid" size="large">
          I have saved them
        </Button>
      </Stack>
    </Page>
  )
}
