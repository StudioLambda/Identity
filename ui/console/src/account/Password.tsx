'use client'

import { Button, Field, Input, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Props for the Password component.
 */
interface PasswordProps {
  readonly hasPassword: boolean
  readonly hasTotp: boolean
}

/**
 * Renders the way to a new password. Someone without one gets their first
 * from an administrator, through a link.
 */
export function Password({ hasPassword, hasTotp }: PasswordProps) {
  const { send, refresh } = useApi()

  async function change(data: FormData) {
    await send('post', '/account/password', {
      body: {
        current_password: String(data.get('current_password')),
        new_password: String(data.get('new_password')),
      },
    })
    toast('Your password is changed', {
      status: 'success',
      description: 'Every other browser is signed out.',
    })
    refresh()
  }

  return (
    <Panel
      title="Password"
      description={
        hasPassword
          ? 'A new one signs you out of every other browser.'
          : 'You have none. An administrator can give you a link that sets one.'
      }
      actions={
        hasPassword && (
          <Button size="small" command="show-modal" commandFor="change-password">
            Change password
          </Button>
        )
      }>
      <FormDialog
        id="change-password"
        title="Change your password"
        submitLabel="Change password"
        action={change}>
        <Field label="Current password" name="current_password" required>
          <Input type="password" autoComplete="current-password" />
        </Field>
        <Field
          label="New password"
          name="new_password"
          hint={`At least ${hasTotp ? 8 : 15} characters`}
          required>
          <Input type="password" autoComplete="new-password" />
        </Field>
      </FormDialog>
    </Panel>
  )
}
