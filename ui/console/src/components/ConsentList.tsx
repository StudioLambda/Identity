'use client'

import { ViewTransition } from 'react'
import { AppWindow } from 'lucide-react'
import { Button, Item, LocalTime, Stack, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Consent } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'

/**
 * Props for the ConsentList component.
 */
interface ConsentListProps {
  /**
   * What the person approved, one entry for each app.
   */
  readonly consents: readonly Consent[]

  /**
   * Takes back what was approved for the app with an id. The list is then
   * read again.
   */
  readonly removeAction: (clientId: string) => Promise<unknown>
}

/**
 * Renders the apps that someone has let in, with what each can do.
 */
export function ConsentList({ consents, removeAction }: ConsentListProps) {
  const { refresh } = useApi()

  async function remove(clientId: string) {
    await removeAction(clientId)
    refresh()
  }

  if (consents.length === 0) {
    return <Text tone="soft">No app has asked for access.</Text>
  }

  return (
    <Stack as="ul" gap="small">
      {consents.map(({ client_id, client_name, scopes, granted_at }) => (
        <ViewTransition key={client_id}>
          <Item
            as="li"
            flush
            media={<AppWindow size={18} />}
            title={client_name}
            description={
              <>
                {scopes.map((scope) => scope.description).join(', ')}. Since{' '}
                <LocalTime value={granted_at} format={{ dateStyle: 'medium' }} />
              </>
            }
            actions={
              <>
                <Button
                  size="small"
                  aria-label={`Remove the access of ${client_name}`}
                  command="show-modal"
                  commandFor={`remove-consent-${client_id}`}>
                  Remove
                </Button>
                <ConfirmDialog
                  id={`remove-consent-${client_id}`}
                  title={`Remove the access of ${client_name}?`}
                  confirmLabel="Remove"
                  action={() => remove(client_id)}>
                  It is signed out within a few minutes, and asks again at the next sign-in.
                </ConfirmDialog>
              </>
            }
          />
        </ViewTransition>
      ))}
    </Stack>
  )
}
