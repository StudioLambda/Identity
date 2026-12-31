import { Field, Input } from '@studiolambda/design'
import { type ApiScope } from 'console:api/schema'
import { AccessFields } from 'console:clients/AccessFields'

/**
 * Props for the ScopeFields component.
 */
interface ScopeFieldsProps {
  /**
   * The place of the scope in the list that is sent, which an error names.
   */
  readonly index: number

  /**
   * The scope as it is now. Left out for a new one.
   */
  readonly scope?: ApiScope
}

/**
 * Renders the fields of a scope. Read them with `readScope`.
 */
export function ScopeFields({ index, scope }: ScopeFieldsProps) {
  return (
    <>
      <Field
        label="Name"
        name={`scopes/${index}/name`}
        hint="What an app asks for, such as orders:read."
        required>
        <Input autoComplete="off" readOnly={scope !== undefined} defaultValue={scope?.name} />
      </Field>
      <Field
        label="Description"
        name={`scopes/${index}/description`}
        hint="What it lets an app do, as people read it, such as See your orders."
        required>
        <Input autoComplete="off" defaultValue={scope?.description} />
      </Field>
      <AccessFields
        name={`scopes/${index}/groups`}
        groups={scope?.groups}
        label="Who can have it"
        everyone="Everyone who can use the app"
        hint="Without a group no person gets it."
      />
    </>
  )
}
