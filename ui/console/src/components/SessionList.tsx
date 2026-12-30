'use client'

import { ViewTransition } from 'react'
import { Laptop, Smartphone } from 'lucide-react'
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
 * Renders the browsers that someone is signed in with. The one that shows
 * the list has no button, because signing out ends it.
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
      {sessions.map(({ id, user_agent, address, last_seen_at, current }) => (
        <ViewTransition key={id}>
          <Item
            as="li"
            flush
            media={isPhone(user_agent) ? <Smartphone size={18} /> : <Laptop size={18} />}
            title={describeBrowser(user_agent)}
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
                  aria-label={`End the session of ${describeBrowser(user_agent)}`}
                  action={() => report(() => end(id))}>
                  End
                </Button>
              )
            }
          />
        </ViewTransition>
      ))}
    </Stack>
  )
}
