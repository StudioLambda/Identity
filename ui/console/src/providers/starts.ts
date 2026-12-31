import { type ProviderKind } from 'console:api/schema'

/**
 * A provider to start from when one is added.
 */
export interface Start {
  /**
   * What it is called in the choice.
   */
  readonly label: string

  /**
   * The name of the button at first.
   */
  readonly name: string
  readonly kind: ProviderKind

  /**
   * Its issuer, or nothing when the person has to say it.
   */
  readonly issuer?: string
}

/**
 * The providers to start from, in the order of the choice.
 */
export const starts = {
  google: {
    label: 'Google',
    name: 'Google',
    kind: 'openid',
    issuer: 'https://accounts.google.com',
  },
  github: { label: 'GitHub', name: 'GitHub', kind: 'github', issuer: 'https://github.com' },
  other: { label: 'Any other with OpenID Connect', name: '', kind: 'openid' },
} as const satisfies Readonly<Record<string, Start>>
