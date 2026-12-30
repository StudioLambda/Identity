import { Badge } from '@studiolambda/design'
import { type User } from 'console:api/schema'

/**
 * Props for the UserState component.
 */
interface UserStateProps {
  readonly user: User
}

/**
 * Renders what keeps a user from signing in, or that nothing does.
 */
export function UserState({ user }: UserStateProps) {
  if (user.disabled) {
    return (
      <Badge size="small" variant="danger">
        Disabled
      </Badge>
    )
  }

  if (!user.has_password) {
    return (
      <Badge size="small" variant="warning">
        No password
      </Badge>
    )
  }

  return <Badge size="small">Active</Badge>
}
