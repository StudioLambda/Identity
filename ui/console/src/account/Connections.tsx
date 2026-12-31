'use client'

import { use } from 'react'
import { Button, Field, Select } from '@studiolambda/design'
import { Reauthentication, toReauthentication } from 'console:account/Reauthentication'
import { useApi } from 'console:api/ApiContext'
import { ConnectionList } from 'console:components/ConnectionList'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Props for the Connections component.
 */
interface ConnectionsProps {
  readonly hasPassword: boolean
}

/**
 * Renders the accounts elsewhere that sign the person in, and the way to
 * connect one. Nothing where this Identity has no providers.
 */
export function Connections({ hasPassword }: ConnectionsProps) {
  const { get, send, session } = useApi()
  // Started together, so that they do not wait for each other.
  const reading = get('/account/connections', {})
  const { data: providers } = use(get('/account/providers', {}))
  const { data: connections } = use(reading)

  async function connect(data: FormData) {
    const { url } = await send('post', '/account/connections', {
      body: {
        provider_id: String(data.get('provider_id')),
        ...toReauthentication(data),
        // A console on another host is not a path of Identity, so it cannot be returned to.
        ...(location.origin === session.issuer && { return_to: location.pathname }),
      },
    })

    location.assign(url)

    // The browser is leaving, so the button waits until then.
    return new Promise(function () {})
  }

  if (providers.length === 0) {
    return null
  }

  return (
    <Panel
      title="Connected accounts"
      description="Sign in here with an account you have elsewhere."
      actions={
        <Button size="small" command="show-modal" commandFor="connect-account">
          Connect an account
        </Button>
      }>
      {connections.length > 0 && (
        <ConnectionList
          connections={connections}
          removeAction={(id) =>
            send('delete', '/account/connections/{connection_id}', { path: { connection_id: id } })
          }
          warning="It no longer signs you in here. The account there stays as it is."
        />
      )}
      <FormDialog
        id="connect-account"
        title="Connect an account"
        submitLabel="Continue"
        action={connect}>
        <Field label="Account" name="provider_id" hint="You sign in there next.">
          <Select>
            {providers.map(({ id, name }) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
        <Reauthentication hasPassword={hasPassword} />
      </FormDialog>
    </Panel>
  )
}
