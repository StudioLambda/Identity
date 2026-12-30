import { ViewTransition } from 'react'
import { Avatar, type AvatarProps } from '@studiolambda/design'
import { type User } from 'console:api/schema'

/**
 * Props for the PersonAvatar component.
 */
interface PersonAvatarProps extends Pick<AvatarProps, 'size'> {
  readonly person: Pick<User, 'id' | 'name' | 'email'>
}

/**
 * Renders the initials of someone, beside their name. It moves with them from
 * a list to their own page, so render each person once on a page.
 */
export function PersonAvatar({ person: { id, name, email }, size }: PersonAvatarProps) {
  return (
    <ViewTransition name={`person-${id}`} default="none" share="auto">
      <Avatar size={size} name={name === '' ? email : name} aria-hidden />
    </ViewTransition>
  )
}
