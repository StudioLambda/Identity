import { type ReactNode } from 'react'
import { Stack, type StackProps } from '@studiolambda/design'

/**
 * Props for the PostForm component.
 */
interface PostFormProps extends Pick<StackProps, 'gap'> {
  /**
   * Where it goes on the server.
   */
  readonly action: string

  /**
   * What the server gave the page only to get it back.
   */
  readonly hidden: Readonly<Record<string, string>>
  readonly children: ReactNode
}

/**
 * Renders a form that the browser sends by itself, so that the server
 * answers with the next page.
 */
export function PostForm({ action, hidden, gap, children }: PostFormProps) {
  return (
    <form method="post" action={action}>
      {Object.entries(hidden).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      <Stack gap={gap}>{children}</Stack>
    </form>
  )
}
