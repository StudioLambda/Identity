import { Check, Info } from 'lucide-react'
import { Button, Stack } from '@studiolambda/design'
import { Page } from 'login:Page'

/**
 * Props for the NoticePage component, as the server sends them.
 */
interface NoticePageProps {
  readonly title: string
  readonly message: string
  readonly is_done: boolean
}

/**
 * Renders a few words and the way to the login: a refusal, a failure, or a
 * thing that is done.
 */
export function NoticePage({ title, message, is_done }: NoticePageProps) {
  return (
    <Page
      media={is_done ? <Check size={26} /> : <Info size={26} />}
      title={title}
      description={message}>
      <Stack>
        <Button href="/login" size="large">
          Go to sign in
        </Button>
      </Stack>
    </Page>
  )
}
