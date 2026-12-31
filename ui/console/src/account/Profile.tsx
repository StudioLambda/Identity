'use client'

import { type ReactNode } from 'react'
import { Badge, Button, DescriptionItem, Field, Input, LocalTime } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Account } from 'console:api/schema'
import { FormDialog } from 'console:components/FormDialog'
import { PersonAvatar } from 'console:components/PersonAvatar'
import { ProfileLayout } from 'console:components/ProfileLayout'

/**
 * Props for the Profile component.
 */
interface ProfileProps {
  readonly account: Account

  /**
   * What belongs to the person.
   */
  readonly children: ReactNode
}

/**
 * Renders who the person is, beside what belongs to them.
 */
export function Profile({ account, children }: ProfileProps) {
  const { send, refresh } = useApi()

  async function rename(data: FormData) {
    await send('patch', '/account', { body: { name: String(data.get('name')) } })
    refresh()
  }

  return (
    <ProfileLayout
      media={<PersonAvatar person={account} size="large" />}
      title={account.name === '' ? account.email : account.name}
      description={account.name === '' ? undefined : account.email}
      badges={
        account.groups.length === 0
          ? undefined
          : account.groups.map((group) => (
              <Badge key={group} size="small">
                {group}
              </Badge>
            ))
      }
      facts={
        <>
          {Object.entries(account.attributes).map(([name, value]) => (
            <DescriptionItem key={name} term={name}>
              {value}
            </DescriptionItem>
          ))}
          <DescriptionItem term="Here since">
            <LocalTime value={account.created_at} format={{ dateStyle: 'medium' }} />
          </DescriptionItem>
        </>
      }
      actions={
        <Button command="show-modal" commandFor="edit-name">
          Change your name
        </Button>
      }>
      {children}
      <FormDialog id="edit-name" title="Change your name" submitLabel="Save" action={rename}>
        <Field label="Name" name="name">
          <Input autoComplete="name" maxLength={200} defaultValue={account.name} />
        </Field>
      </FormDialog>
    </ProfileLayout>
  )
}
