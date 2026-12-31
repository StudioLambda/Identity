import { Server } from 'lucide-react'
import { Item, Link, Stack, Text } from '@studiolambda/design'
import { type Api, type ApiScope } from 'console:api/schema'
import { Panel } from 'console:components/Panel'

/**
 * A scope together with the API it is of.
 */
interface ScopeOfApi extends ApiScope {
  readonly api: Api
}

/**
 * Props for the GroupScopes component.
 */
interface GroupScopesProps {
  /**
   * The scopes that are limited to the group.
   */
  readonly scopes: readonly ScopeOfApi[]
}

/**
 * Renders what the members of a group may do in the APIs and others may not.
 */
export function GroupScopes({ scopes }: GroupScopesProps) {
  return (
    <Panel
      title="Permissions"
      description="What only some groups may do in your APIs, this one among them.">
      {scopes.length === 0 && <Text tone="soft">No scope of an API is limited to it.</Text>}
      <Stack as="ul" gap="tiny">
        {scopes.map(({ name, description, api }) => (
          <Item
            key={name}
            as="li"
            flush
            media={<Server size={18} />}
            title={description}
            description={
              <>
                {name} in <Link href={`#apis/${api.id}`}>{api.name}</Link>
              </>
            }
          />
        ))}
      </Stack>
    </Panel>
  )
}
