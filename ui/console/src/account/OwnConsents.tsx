'use client'

import { use } from 'react'
import { useApi } from 'console:api/ApiContext'
import { ConsentList } from 'console:components/ConsentList'
import { Panel } from 'console:components/Panel'

/**
 * Renders the apps that the person has let in.
 */
export function OwnConsents() {
  const { get, send } = useApi()
  const { data: consents } = use(get('/account/consents', { query: { limit: 200 } }))

  return (
    <Panel title="Apps with access" description="What you agreed to when an app asked.">
      <ConsentList
        consents={consents}
        removeAction={(clientId) =>
          send('delete', '/account/consents/{client_id}', { path: { client_id: clientId } })
        }
      />
    </Panel>
  )
}
