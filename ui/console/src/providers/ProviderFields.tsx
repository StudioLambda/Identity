import { Field, Input, Switch, TagInput } from '@studiolambda/design'
import { type Provider } from 'console:api/schema'

/**
 * Props for the ProviderFields component.
 */
interface ProviderFieldsProps {
  /**
   * The provider as it is now, or nothing for a new one.
   */
  readonly provider?: Provider

  /**
   * The name at first, when there is no provider yet.
   */
  readonly name?: string
}

/**
 * Renders the fields of everything about a provider that can change. Read
 * them with `readProvider`.
 */
export function ProviderFields({ provider, name }: ProviderFieldsProps) {
  const isNew = provider === undefined

  return (
    <>
      <Field label="Name" name="name" hint="What the button on the login page says." required>
        <Input autoComplete="off" maxLength={64} defaultValue={provider?.name ?? name} />
      </Field>
      <Field label="Client id" name="client_id" hint="Who Identity is there." required>
        <Input autoComplete="off" defaultValue={provider?.client_id} />
      </Field>
      <Field
        label="Client secret"
        name="client_secret"
        hint={isNew ? undefined : 'Leave it empty to keep the one it has.'}
        required={isNew}>
        <Input type="password" autoComplete="off" />
      </Field>
      <Switch
        name="creates_users"
        defaultChecked={provider?.creates_users ?? false}
        hint="Otherwise only people who have one can use it.">
        New people get an account
      </Switch>
      <Field
        label="Only from these domains"
        name="domains"
        hint="Such as example.com, for new accounts. Empty means everyone who can sign in there.">
        <TagInput defaultValue={provider?.domains} />
      </Field>
      <Switch
        name="trusts_email"
        defaultChecked={provider?.trusts_email ?? false}
        hint="Somebody with a verified address there gets into the account that has the same address here. Never an administrator.">
        Trust its addresses
      </Switch>
    </>
  )
}
