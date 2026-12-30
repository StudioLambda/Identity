'use client'

import { useEffect, useId, useRef, type ReactNode } from 'react'
import { Button, CodeBlock, Dialog, Stack, Text } from '@studiolambda/design'

/**
 * Props for the SecretDialog component.
 */
interface SecretDialogProps {
  /**
   * The title of the dialog.
   */
  readonly title: string

  /**
   * What the secret is, such as `Secret` or `Link`.
   */
  readonly label: string

  /**
   * The secret. The dialog opens when there is one.
   */
  readonly secret: string | undefined

  /**
   * Called when the dialog closes. Forget the secret here, so that nobody
   * can show it again.
   */
  readonly onClose: () => void

  /**
   * What to do with it.
   */
  readonly children: ReactNode
}

/**
 * Renders something that the API gives once, with a button that copies it.
 */
export function SecretDialog({ title, label, secret, onClose, children }: SecretDialogProps) {
  const id = useId()
  const dialog = useRef<HTMLDialogElement>(null)

  useEffect(
    function () {
      if (secret !== undefined) {
        dialog.current?.showModal()
      }
    },
    [secret]
  )

  return (
    <Dialog
      ref={dialog}
      id={id}
      title={title}
      onClose={onClose}
      actions={
        <Button variant="solid" command="close" commandFor={id}>
          Done
        </Button>
      }>
      <Stack gap="large">
        <Text>{children}</Text>
        {secret !== undefined && <CodeBlock label={label}>{secret}</CodeBlock>}
      </Stack>
    </Dialog>
  )
}
