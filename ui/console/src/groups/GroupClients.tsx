import { AppWindow } from 'lucide-react'
import { Item, Link, Stack, Text } from '@studiolambda/design'
import { type Client } from 'console:api/schema'
import { Panel } from 'console:components/Panel'

/**
 * Props for the GroupClients component.
 */
interface GroupClientsProps {
  /**
   * The clients that are limited to the group.
   */
  readonly clients: readonly Client[]
}

/**
 * Renders the apps that the members of a group can use and others cannot.
 */
export function GroupClients({ clients }: GroupClientsProps) {
  return (
    <Panel
      title="Clients"
      description="The apps that are only for some groups, this one among them.">
      {clients.length === 0 && <Text tone="soft">No app is limited to it.</Text>}
      <Stack as="ul" gap="tiny">
        {clients.map(({ id, name }) => (
          <Item
            key={id}
            as="li"
            flush
            media={<AppWindow size={18} />}
            title={<Link href={`#clients/${encodeURIComponent(id)}`}>{name}</Link>}
          />
        ))}
      </Stack>
    </Panel>
  )
}
