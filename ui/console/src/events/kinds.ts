/**
 * The kinds of events that the contract names, for the filter. The API adds
 * more over time, so the list of events shows those that are not here too.
 */
export const kinds = [
  'login_succeeded',
  'login_failed',
  'account_locked',
  'logged_out',
  'tokens_granted',
  'refresh_reused',
  'consent_granted',
  'consent_revoked',
  'device_approved',
  'device_refused',
  'access_denied',
  'user_created',
  'user_updated',
  'user_deleted',
  'link_issued',
  'password_set',
  'session_revoked',
  'factor_added',
  'factor_removed',
  'group_created',
  'group_updated',
  'group_deleted',
  'member_added',
  'member_removed',
  'client_created',
  'client_updated',
  'client_deleted',
  'client_secret_rotated',
  'api_created',
  'api_updated',
  'api_deleted',
  'attribute_created',
  'attribute_updated',
  'attribute_deleted',
  'key_prepared',
  'key_promoted',
  'key_dropped',
  'provider_created',
  'provider_updated',
  'provider_deleted',
  'connection_added',
  'connection_removed',
  'secrets_resealed',
  'brand_updated',
  'sign_up_updated',
  'email_sent',
  'email_failed',
] as const

/**
 * Writes a kind in words.
 *
 * @param kind - A kind, also one that is not in the list.
 * @returns Such as `Login failed`.
 *
 * @example
 * toWords('login_failed')
 */
export function toWords(kind: string) {
  const words = kind.replaceAll('_', ' ')

  return `${words.charAt(0).toUpperCase()}${words.slice(1)}`
}
