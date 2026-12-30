'use client'

import { use, ViewTransition } from 'react'
import { KeyRound, Lock, Smartphone } from 'lucide-react'
import { Button, Item, LocalTime, Stack } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Factor, type User } from 'console:api/schema'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { Panel } from 'console:components/Panel'

function toName({ kind, name }: Factor) {
  if (kind === 'totp') {
    return 'Authenticator app'
  }

  return name === '' ? 'Passkey' : name
}

function describePassword({ has_password }: User, hasFactors: boolean) {
  if (!has_password) {
    return 'None yet. A link lets them set one.'
  }

  return hasFactors ? 'Set' : 'Set, and enough to sign in'
}

/**
 * Props for the UserFactors component.
 */
interface UserFactorsProps {
  readonly user: User
}

/**
 * Renders what a user proves who they are with.
 */
export function UserFactors({ user }: UserFactorsProps) {
  const { get, send, refresh } = useApi()
  const { data: factors } = use(get('/users/{user_id}/factors', { path: { user_id: user.id } }))

  async function remove(factorId: string) {
    await send('delete', '/users/{user_id}/factors/{factor_id}', {
      path: { user_id: user.id, factor_id: factorId },
    })
    refresh()
  }

  return (
    <Panel title="Sign-in">
      <Stack as="ul" gap="tiny">
        <Item
          as="li"
          flush
          media={<Lock size={18} />}
          title="Password"
          description={describePassword(user, factors.length > 0)}
        />
        {factors.map((factor) => (
          <ViewTransition key={factor.id}>
            <Item
              as="li"
              flush
              media={factor.kind === 'totp' ? <Smartphone size={18} /> : <KeyRound size={18} />}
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
          </ViewTransition>
        ))}
      </Stack>
    </Panel>
  )
}
