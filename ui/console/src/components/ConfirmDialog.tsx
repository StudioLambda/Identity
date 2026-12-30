'use client'

import { type ReactNode } from 'react'
import { Button, Dialog, Text } from '@studiolambda/design'
import { report } from 'console:api/attempt'

/**
 * Props for the ConfirmDialog component.
 */
interface ConfirmDialogProps {
  /**
   * What the button that opens it names in `commandFor`.
   */
  readonly id: string

  /**
   * The question, such as `Delete Ada?`.
   */
  readonly title: string

  /**
   * The name of the button that does it.
   */
  readonly confirmLabel: string

  /**
   * Does it. A failure is shown in a toast.
   */
  readonly action: () => Promise<unknown>

  /**
   * What happens then, and whether it can be undone.
   */
  readonly children: ReactNode
}

/**
 * Renders the question that comes before something that ends or deletes.
 */
export function ConfirmDialog({ id, title, confirmLabel, action, children }: ConfirmDialogProps) {
  return (
    <Dialog
      id={id}
      size="small"
      title={title}
      actions={
        <>
          <Button command="close" commandFor={id}>
            Cancel
          </Button>
          <Button variant="danger" action={() => report(action)} command="close" commandFor={id}>
            {confirmLabel}
          </Button>
        </>
      }>
      <Text>{children}</Text>
    </Dialog>
  )
}
