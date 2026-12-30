'use client'

import { useActionState, useId, useRef, type ReactNode } from 'react'
import { Alert, Button, Dialog, Form, Stack } from '@studiolambda/design'
import { attempt, type FormErrors } from 'console:api/attempt'

const noErrors: FormErrors = {}

/**
 * Props for the FormDialog component.
 */
interface FormDialogProps {
  /**
   * What the button that opens it names in `commandFor`.
   */
  readonly id: string

  /**
   * The title of the dialog.
   */
  readonly title: string

  /**
   * The name of the button that sends the form.
   */
  readonly submitLabel: string

  /**
   * Opens it at the end of the screen, for a form with many fields.
   */
  readonly side?: 'end'

  /**
   * Sends the form. An error of a field shows on the Field with its name,
   * and any other above them.
   */
  readonly action: (data: FormData) => Promise<unknown>

  /**
   * The fields.
   */
  readonly children: ReactNode
}

/**
 * Renders a form in a dialog, which closes once the form worked.
 */
export function FormDialog({ id, title, submitLabel, side, action, children }: FormDialogProps) {
  const formId = useId()
  const dialog = useRef<HTMLDialogElement>(null)

  const [errors, submit] = useActionState(async function (_: FormErrors, data: FormData) {
    const errors = await attempt(() => action(data))

    if (Object.keys(errors).length === 0) {
      dialog.current?.close()
    }

    return errors
  }, noErrors)

  return (
    <Dialog
      ref={dialog}
      id={id}
      side={side}
      title={title}
      actions={
        <Button type="submit" variant="solid" form={formId}>
          {submitLabel}
        </Button>
      }>
      <Form id={formId} action={submit} errors={errors}>
        <Stack gap="large">
          {errors.form !== undefined && <Alert status="error">{errors.form}</Alert>}
          {children}
        </Stack>
      </Form>
    </Dialog>
  )
}
