'use client'

import { use } from 'react'
import { KeySquare } from 'lucide-react'
import { Button, Item, Stack, Text, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Api, type ApiScope, type Client } from 'console:api/schema'
import { readScope } from 'console:apis/readScope'
import { ScopeFields } from 'console:apis/ScopeFields'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'
import { Panel } from 'console:components/Panel'

/**
 * Says in words who can have a scope.
 */
function describeHolders(groups: ApiScope['groups'], names: ReadonlyMap<string, string>) {
  if (groups === null) {
    return 'everyone'
  }

  return groups.length === 0
    ? 'nobody, because it has no group'
    : `members of ${groups.map((group) => names.get(group) ?? group).join(', ')}`
}

/**
 * Props for the ApiScopes component.
 */
interface ApiScopesProps {
  readonly api: Api

  /**
   * The clients that may ask for some scope of the API.
   */
  readonly clients: readonly Client[]
}

/**
 * Renders the scopes of an API, and the way to change them.
 */
export function ApiScopes({ api, clients }: ApiScopesProps) {
  const { get, send, refresh } = useApi()
  const { data: groups } = use(get('/groups', { query: { limit: 200 } }))
  const { scopes } = api
  const names = new Map(groups.map((group) => [group.id, group.name]))

  async function save(scopes: readonly ApiScope[]) {
    await send('patch', '/apis/{api_id}', {
      path: { api_id: api.id },
      body: { scopes: [...scopes] },
    })
    refresh()
  }

  async function remove(name: string) {
    await save(scopes.filter((scope) => scope.name !== name))
    toast(`${name} is deleted`, { status: 'success' })
  }

  /**
   * Names the apps that a scope would be taken from.
   */
  function describeUse(name: string) {
    const users = clients.filter((client) => client.scopes.includes(name))

    return users.length > 0 && `${users.map((client) => client.name).join(', ')} may ask for it. `
  }

  return (
    <Panel
      title="Scopes"
      description="What an app can ask to do in it, and who can have each."
      actions={
        <Button size="small" command="show-modal" commandFor="new-scope">
          Add
        </Button>
      }>
      {scopes.length === 0 && <Text tone="soft">It has no scopes yet.</Text>}
      <Stack as="ul" gap="small">
        {scopes.map(({ name, description, groups }, index) => (
          <Item
            key={name}
            as="li"
            flush
            media={<KeySquare size={18} />}
            title={description}
            description={`${name}, for ${describeHolders(groups, names)}`}
            actions={
              <>
                <Button
                  size="small"
                  aria-label={`Edit ${name}`}
                  command="show-modal"
                  commandFor={`edit-scope-${index}`}>
                  Edit
                </Button>
                <Button
                  size="small"
                  aria-label={`Delete ${name}`}
                  command="show-modal"
                  commandFor={`delete-scope-${index}`}>
                  Delete
                </Button>
              </>
            }
          />
        ))}
      </Stack>
      {scopes.map((scope, index) => (
        <FormDialog
          key={scope.name}
          id={`edit-scope-${index}`}
          title="Edit the scope"
          submitLabel="Save"
          action={(data) => save(scopes.with(index, readScope(data, index)))}>
          {/* The key starts the fields again from what was saved. */}
          <ScopeFields key={JSON.stringify(scope)} index={index} scope={scope} />
        </FormDialog>
      ))}
      {scopes.map(({ name }, index) => (
        <ConfirmDialog
          key={name}
          id={`delete-scope-${index}`}
          title={`Delete ${name}?`}
          confirmLabel="Delete"
          action={() => remove(name)}>
          {describeUse(name)}No app gets it from now on. A token that has it keeps it for a few
          minutes.
        </ConfirmDialog>
      ))}
      <FormDialog
        id="new-scope"
        title="New scope"
        submitLabel="Add"
        action={(data) => save([...scopes, readScope(data, scopes.length)])}>
        <ScopeFields key={scopes.length} index={scopes.length} />
      </FormDialog>
    </Panel>
  )
}
