'use client'

import { use } from 'react'
import { Button, Item, LocalTime, Section, Stack, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Factor } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'

function toName({ kind, name }: Factor) {
  if (kind === 'totp') {
    return 'Authenticator app'
  }

  return name === '' ? 'Passkey' : name
}

/**
 * Props for the UserFactors component.
 */
interface UserFactorsProps {
  readonly userId: string
}

/**
 * Renders what a user proves who they are with, besides the password.
 */
export function UserFactors({ userId }: UserFactorsProps) {
  const { get, send, refresh } = useApi()
  const { data: factors } = use(get('/users/{user_id}/factors', { path: { user_id: userId } }))

  async function remove(factorId: string) {
    await send('delete', '/users/{user_id}/factors/{factor_id}', {
      path: { user_id: userId, factor_id: factorId },
    })
    refresh()
  }

  return (
    <Section title="Second factors" titleSize="body">
      {factors.length === 0 && <Text tone="soft">None. A password is enough to sign in.</Text>}
      <Stack as="ul" gap="large">
        {factors.map((factor) => (
          <Item
            key={factor.id}
            as="li"
            flush
            title={toName(factor)}
            description={
              factor.last_used_at === null ? (
                'Never used'
              ) : (
                <>
                  Last used <LocalTime value={factor.last_used_at} />
                </>
              )
            }
            actions={
              <>
                <Button
                  size="small"
                  aria-label={`Remove ${toName(factor)}`}
                  command="show-modal"
                  commandFor={`remove-${factor.id}`}>
                  Remove
                </Button>
                <ConfirmDialog
                  id={`remove-${factor.id}`}
                  title={`Remove ${toName(factor)}?`}
                  confirmLabel="Remove"
                  action={() => remove(factor.id)}>
                  For someone who lost it. They can add it again after they sign in.
                </ConfirmDialog>
              </>
            }
          />
        ))}
      </Stack>
    </Section>
  )
}
