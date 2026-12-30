import { Avatar } from '@studiolambda/design'

/**
 * Props for the Person component. Someone with no name has the initials of
 * their address, and nobody at all has a placeholder.
 */
interface PersonProps {
  readonly name?: string
  readonly email?: string
}

/**
 * Renders the picture of the person that a page is about.
 */
export function Person({ name, email }: PersonProps) {
  return <Avatar size="large" name={name || email || undefined} aria-hidden />
}
