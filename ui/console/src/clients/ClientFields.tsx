'use client'

import { use } from 'react'
import { Field, Input, Select, Switch, Textarea } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Client } from 'console:api/schema'
import { Choices } from 'console:clients/Choices'
import { grants, scopes } from 'console:clients/terms'

/**
 * Props for the ClientFields component.
 */
interface ClientFieldsProps {
  /**
   * The client as it is now. Defaults to what most new ones need.
   */
  readonly client?: Client
}

/**
 * Renders the fields of everything about a client that can change. Read
 * them with `readClient`.
 */
export function ClientFields({ client }: ClientFieldsProps) {
  const { get } = useApi()
  // Started together, so that they do not wait for each other.
  const readingApis = get('/apis', { query: { limit: 200 } })
  const readingAttributes = get('/attributes', {})
  const { data: apis } = use(readingApis)
  const { data: attributes } = use(readingAttributes)
  const alone = attributes.filter((attribute) => !attribute.with_profile)
  const asked = client?.scopes ?? ['openid', 'profile', 'email']

  return (
    <>
      <Field label="Name" name="name" hint="People see it when they sign in." required>
        <Input autoComplete="off" maxLength={64} defaultValue={client?.name} />
      </Field>
      <Field
        label="Redirect addresses"
        name="redirect_uris"
        hint="Where a login returns to. One on each line, with https.">
        <Textarea defaultValue={client?.redirect_uris.join('\n')} />
      </Field>
      <Field
        label="Addresses after a logout"
        name="post_logout_redirect_uris"
        hint="One on each line, with https.">
        <Textarea defaultValue={client?.post_logout_redirect_uris.join('\n')} />
      </Field>
      <Field
        label="Logout notices"
        name="backchannel_logout_uri"
        hint="Where Identity tells the app that somebody is signed out. The app has to support back-channel logout.">
        <Input type="url" autoComplete="off" defaultValue={client?.backchannel_logout_uri ?? ''} />
      </Field>
      <Choices
        label="What it can do"
        name="grants"
        choices={grants}
        defaultValue={client?.grants ?? ['authorization_code', 'refresh_token']}
      />
      <Choices label="What it may ask for" name="scopes" choices={scopes} defaultValue={asked} />
      {alone.length > 0 && (
        <Choices
          label="What else it may know about people"
          name="scopes"
          choices={Object.fromEntries(alone.map(({ name, description }) => [name, description]))}
          defaultValue={asked}
        />
      )}
      {apis
        .filter((api) => api.scopes.length > 0)
        .map(({ id, name, scopes }) => (
          <Choices
            key={id}
            label={`What it may ask for in ${name}`}
            name="scopes"
            choices={Object.fromEntries(scopes.map((scope) => [scope.name, scope.description]))}
            defaultValue={asked}
          />
        ))}
      <Field
        label="Signature of its tokens"
        name="signing_algorithm"
        hint="Choose RS256 only for an app that cannot read ES256.">
        <Select defaultValue={client?.signing_algorithm ?? 'ES256'}>
          <option>ES256</option>
          <option>RS256</option>
        </Select>
      </Field>
      <Switch
        name="trusted"
        defaultChecked={client?.trusted ?? false}
        hint="People are not asked whether it may see their data. For your own apps.">
        Trusted
      </Switch>
      <Switch
        name="requires_second_factor"
        defaultChecked={client?.requires_second_factor ?? false}
        hint="A password alone does not open it. Whoever has nothing more sets it up while they sign in.">
        Second factor
      </Switch>
    </>
  )
}
