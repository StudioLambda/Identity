'use client'

import { use } from 'react'
import { Button } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { Panel } from 'console:components/Panel'
import { SessionList } from 'console:components/SessionList'

/**
 * Renders the browsers that the person is signed in with.
 */
export function OwnSessions() {
  const { get, send, refresh } = useApi()
  const { data: sessions } = use(get('/account/sessions', { query: { limit: 200 } }))

  async function endOthers() {
    await send('delete', '/account/sessions', {})
    refresh()
  }

  return (
    <Panel
      title="Where you are signed in"
      actions={
        sessions.length > 1 && (
          <Button size="small" action={() => report(endOthers)}>
            Sign out everywhere else
          </Button>
        )
      }>
      <SessionList
        sessions={sessions}
        endAction={(id) =>
          send('delete', '/account/sessions/{session_id}', { path: { session_id: id } })
        }
      />
    </Panel>
  )
}
