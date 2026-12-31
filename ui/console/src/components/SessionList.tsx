'use client'

import { ViewTransition } from 'react'
import { Laptop, MonitorSmartphone, Smartphone } from 'lucide-react'
import { Badge, Button, Item, LocalTime, Stack, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type Session } from 'console:api/schema'
import { describeBrowser, isPhone } from 'console:describeBrowser'

/**
 * Props for the SessionList component.
 */
interface SessionListProps {
  /**
   * The sessions to show.
   */
  readonly sessions: readonly Session[]

  /**
   * Ends the session with an id. The list is then read again.
   */
  readonly endAction: (id: string) => Promise<unknown>
}

/**
 * Returns the icon of a session.
 */
function iconOf({ app, user_agent }: Session) {
  if (app !== null) {
    return <MonitorSmartphone size={18} />
  }

  return isPhone(user_agent) ? <Smartphone size={18} /> : <Laptop size={18} />
}

/**
 * Renders the browsers that someone is signed in with, and the apps on
 * devices that they let in. The browser that shows the list has no button, because signing out ends it.
 */
export function SessionList({ sessions, endAction }: SessionListProps) {
  const { refresh } = useApi()

  async function end(id: string) {
    await endAction(id)
    refresh()
  }

  if (sessions.length === 0) {
    return <Text tone="soft">Not signed in anywhere.</Text>
  }

  return (
    <Stack as="ul" gap="tiny">
      {sessions.map((session) => {
        const { id, app, user_agent, address, last_seen_at, current } = session
        const name = app === null ? describeBrowser(user_agent) : `${app} on a device`

        return (
          <ViewTransition key={id}>
            <Item
              as="li"
              flush
              media={iconOf(session)}
              title={name}
              description={
                <>
                  Last used <LocalTime value={last_seen_at} />
                  {address !== '' && ` from ${address}`}
                </>
              }
              actions={
                current ? (
                  <Badge>This browser</Badge>
                ) : (
                  <Button
                    size="small"
                    aria-label={`End the session of ${name}`}
                    action={() => report(() => end(id))}>
                    End
                  </Button>
                )
              }
            />
          </ViewTransition>
        )
      })}
    </Stack>
  )
}
