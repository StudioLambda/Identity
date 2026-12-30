'use client'

import { use, ViewTransition } from 'react'
import { KeyRound } from 'lucide-react'
import {
  Button,
  Field,
  InlineEdit,
  Input,
  Item,
  LocalTime,
  Section,
  Stack,
  Text,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { createPasskey } from 'console:account/createPasskey'
import { Reauthentication, toReauthentication } from 'console:account/Reauthentication'
import { ConfirmDialog } from 'console:components/ConfirmDialog'
import { FormDialog } from 'console:components/FormDialog'

/**
 * Props for the Passkeys component.
 */
interface PasskeysProps {
  readonly hasPassword: boolean
}

/**
 * Renders the passkeys of the person, and the way to add, rename or remove
 * one.
 */
export function Passkeys({ hasPassword }: PasskeysProps) {
  const { get, send, refresh } = useApi()
  const { data: passkeys } = use(get('/account/passkeys', {}))

  async function add(data: FormData) {
    const registration = await send('post', '/account/passkeys/registrations', {
      body: toReauthentication(data),
    })

    const credential = await createPasskey(registration.options)

    await send('post', '/account/passkeys', {
      body: { registration_id: registration.id, name: String(data.get('name')), credential },
    })

    refresh()
  }

  async function rename(id: string, name: string) {
    await send('patch', '/account/passkeys/{passkey_id}', {
      path: { passkey_id: id },
      body: { name },
    })

    refresh()
  }

  async function remove(id: string) {
    await send('delete', '/account/passkeys/{passkey_id}', { path: { passkey_id: id } })
    refresh()
  }

  return (
    <Section
      title="Passkeys"
      titleSize="body"
      description="Sign in with your fingerprint, your face or the lock of your device."
      actions={
        <Button command="show-modal" commandFor="add-passkey">
          Add a passkey
        </Button>
      }>
      {passkeys.length > 0 && (
        <Stack as="ul" gap="tiny">
          {passkeys.map(({ id, name, created_at, last_used_at }) => (
            <ViewTransition key={id}>
              <Item
                as="li"
                flush
                media={<KeyRound size={18} />}
                title={
                  <InlineEdit
                    label={`Name of ${name}`}
                    value={name}
                    maxLength={64}
                    required
                    action={(value) => report(() => rename(id, value))}
                  />
                }
                description={
                  last_used_at === null ? (
                    <>
                      Added <LocalTime value={created_at} />, never used
                    </>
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
                      aria-label={`Remove ${name}`}
                      command="show-modal"
                      commandFor={`remove-${id}`}>
                      Remove
                    </Button>
                    <ConfirmDialog
                      id={`remove-${id}`}
                      title={`Remove ${name}?`}
                      confirmLabel="Remove"
                      action={() => remove(id)}>
                      It no longer signs you in. Your device may still offer it until you delete it
                      there too.
                    </ConfirmDialog>
                  </>
                }
              />
            </ViewTransition>
          ))}
        </Stack>
      )}
      <FormDialog id="add-passkey" title="Add a passkey" submitLabel="Continue" action={add}>
        <Text>Your browser asks you to confirm next.</Text>
        <Field label="Name" name="name" hint="Such as Laptop, to tell them apart." required>
          <Input maxLength={64} />
        </Field>
        <Reauthentication hasPassword={hasPassword} />
      </FormDialog>
    </Section>
  )
}
