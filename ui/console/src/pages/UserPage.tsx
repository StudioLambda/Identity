'use client'

import { use } from 'react'
import { useApi } from 'console:api/ApiContext'
import { ConsentList } from 'console:components/ConsentList'
import { Panel } from 'console:components/Panel'
import { SessionList } from 'console:components/SessionList'
import { type PageProps } from 'console:pages/pages'
import { UserConnections } from 'console:users/UserConnections'
import { UserFactors } from 'console:users/UserFactors'
import { UserGroups } from 'console:users/UserGroups'
import { UserProfile } from 'console:users/UserProfile'

/**
 * Renders a user, and everything that belongs to them.
 */
export function UserPage({ id }: PageProps) {
  const { get, send } = useApi()
  const path = { user_id: id }
  // Started together, so that they do not wait for each other.
  const reading = get('/users/{user_id}', { path })
  const readingSessions = get('/users/{user_id}/sessions', { path, query: { limit: 200 } })
  const readingConsents = get('/users/{user_id}/consents', { path, query: { limit: 200 } })

  get('/users/{user_id}/groups', { path, query: { limit: 200 } })
  get('/users/{user_id}/factors', { path })
  get('/users/{user_id}/connections', { path })
  get('/instance', {})
  get('/attributes', {})

  const user = use(reading)
  const { data: sessions } = use(readingSessions)
  const { data: consents } = use(readingConsents)

  function endSession(sessionId: string) {
    return send('delete', '/users/{user_id}/sessions/{session_id}', {
      path: { user_id: id, session_id: sessionId },
    })
  }

  function removeConsent(clientId: string) {
    return send('delete', '/users/{user_id}/consents/{client_id}', {
      path: { user_id: id, client_id: clientId },
    })
  }

  return (
    <UserProfile user={user} hasSessions={sessions.length > 0}>
      <UserGroups userId={id} />
      <UserFactors user={user} />
      <Panel title="Apps with access" description="What they agreed to when an app asked.">
        <ConsentList consents={consents} removeAction={removeConsent} />
      </Panel>
      <UserConnections userId={id} />
      <Panel title="Sessions">
        <SessionList sessions={sessions} endAction={endSession} />
      </Panel>
    </UserProfile>
  )
}
