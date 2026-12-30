import { Field, Input } from '@studiolambda/design'

/**
 * Reads the password that Reauthentication asked for, as the API takes it.
 *
 * @param data - The form that it is in.
 *
 * @example
 * const body = toReauthentication(data)
 */
export function toReauthentication(data: FormData) {
  const password = data.get('current_password')

  return password === null ? {} : { current_password: String(password) }
}

/**
 * Props for the Reauthentication component.
 */
interface ReauthenticationProps {
  readonly hasPassword: boolean
}

/**
 * Renders the question for the current password, which the API needs for
 * what a stolen token must not do. An account without one is not asked.
 */
export function Reauthentication({ hasPassword }: ReauthenticationProps) {
  if (!hasPassword) {
    return null
  }

  return (
    <Field label="Current password" name="current_password" required>
      <Input type="password" autoComplete="current-password" />
    </Field>
  )
}
