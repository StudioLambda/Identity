'use client'

import { use } from 'react'
import { useApi } from 'console:api/ApiContext'
import { ConnectionList } from 'console:components/ConnectionList'
import { Panel } from 'console:components/Panel'

/**
 * Props for the UserConnections component.
 */
interface UserConnectionsProps {
  readonly userId: string
}

/**
 * Renders the accounts elsewhere that sign a user in, or nothing when there
 * are none.
 */
export function UserConnections({ userId }: UserConnectionsProps) {
  const { get, send } = useApi()
  const path = { user_id: userId }
  const { data: connections } = use(get('/users/{user_id}/connections', { path }))

  if (connections.length === 0) {
    return null
  }

  return (
    <Panel title="Connected accounts">
      <ConnectionList
        connections={connections}
        removeAction={(id) =>
          send('delete', '/users/{user_id}/connections/{connection_id}', {
            path: { user_id: userId, connection_id: id },
          })
        }
        warning="It no longer signs them in, even when it is the only way they have."
      />
    </Panel>
  )
}
