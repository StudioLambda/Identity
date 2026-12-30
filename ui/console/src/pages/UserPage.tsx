'use client'

import { use } from 'react'
import { Section } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { PersonAvatar } from 'console:components/PersonAvatar'
import { SessionList } from 'console:components/SessionList'
import { type PageProps } from 'console:pages/pages'
import { UserActions } from 'console:users/UserActions'
import { UserFactors } from 'console:users/UserFactors'
import { UserGroups } from 'console:users/UserGroups'
import { UserLink } from 'console:users/UserLink'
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

  get('/users/{user_id}/groups', { path, query: { limit: 200 } })
  get('/users/{user_id}/factors', { path })

  const user = use(reading)
  const { data: sessions } = use(readingSessions)

  return (
    <Section
      level={1}
      titleSize="heading"
      media={<PersonAvatar person={user} size="large" />}
      title={user.name === '' ? user.email : user.name}
      description={user.name === '' ? undefined : user.email}
      gap="huge"
      actions={<UserLink user={user} />}>
      <UserProfile user={user} />
      <UserGroups userId={id} />
      <UserFactors userId={id} />
      <Section title="Sessions" titleSize="body">
        <SessionList
          sessions={sessions}
          endAction={(sessionId) =>
            send('delete', '/users/{user_id}/sessions/{session_id}', {
              path: { user_id: id, session_id: sessionId },
            })
          }
        />
      </Section>
      <UserActions user={user} hasSessions={sessions.length > 0} />
    </Section>
  )
}
