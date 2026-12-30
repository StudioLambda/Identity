'use client'

import { Suspense, use } from 'react'
import { Avatar, Menu, MenuItem, SidebarButton, Skeleton } from '@studiolambda/design'
import { type Account } from 'console:api/schema'

/**
 * Props for the Person component.
 */
interface PersonProps {
  /**
   * Who is signed in, or `undefined` when they could not be read.
   */
  readonly person: Promise<Account | undefined>

  readonly onSignOut: () => void
}

function PersonButton({ person }: Pick<PersonProps, 'person'>) {
  const { name = '', email = 'You' } = use(person) ?? {}
  const label = name === '' ? email : name

  return (
    <SidebarButton
      icon={<Avatar size="small" name={label} aria-hidden />}
      popoverTarget="person"
      aria-haspopup="menu">
      {label}
    </SidebarButton>
  )
}

/**
 * Renders who is signed in, with a menu of what is theirs.
 */
export function Person({ person, onSignOut }: PersonProps) {
  return (
    <>
      <Suspense
        fallback={
          <SidebarButton icon={<Avatar size="small" />} disabled>
            <Skeleton />
          </SidebarButton>
        }>
        <PersonButton person={person} />
      </Suspense>
      <Menu id="person" label="Your account">
        <MenuItem href="#account">Your account</MenuItem>
        <MenuItem action={async () => onSignOut()}>Sign out</MenuItem>
      </Menu>
    </>
  )
}
