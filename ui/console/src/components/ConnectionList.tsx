'use client'

import { ViewTransition, type ReactNode } from 'react'
import { LogIn } from 'lucide-react'
import { Button, Item, LocalTime, Stack } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Connection } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'

/**
 * Props for the ConnectionList component.
 */
interface ConnectionListProps {
  readonly connections: readonly Connection[]

  /**
   * Removes the connection with an id.
   */
  readonly removeAction: (id: string) => Promise<unknown>

  /**
   * What happens when one is removed.
   */
  readonly warning: ReactNode
}

/**
 * Renders the accounts at providers that sign somebody in.
 */
export function ConnectionList({ connections, removeAction, warning }: ConnectionListProps) {
  const { refresh } = useApi()

  async function remove(id: string) {
    await removeAction(id)
    refresh()
  }

  return (
    <Stack as="ul" gap="tiny">
      {connections.map(({ id, provider_name, label, last_used_at }) => (
        <ViewTransition key={id}>
          <Item
            as="li"
            flush
            media={<LogIn size={18} />}
            title={`${label} at ${provider_name}`}
            description={
              last_used_at === null ? (
                'Never used'
              ) : (
                <>
                  Last used <LocalTime value={last_used_at} />
                </>
              )
            }
            actions={
              <>
                <Button
                  size="small"
                  aria-label={`Remove ${label} at ${provider_name}`}
                  command="show-modal"
                  commandFor={`remove-${id}`}>
                  Remove
                </Button>
                <ConfirmDialog
                  id={`remove-${id}`}
                  title={`Remove ${label} at ${provider_name}?`}
                  confirmLabel="Remove"
                  action={() => remove(id)}>
                  {warning}
                </ConfirmDialog>
              </>
            }
          />
        </ViewTransition>
      ))}
    </Stack>
  )
}
