import { type ClientKind, type GrantType, type Scopes } from 'console:api/schema'

/**
 * A scope of the API.
 */
type Scope = Scopes[number]

/**
 * What each kind of client is, in words.
 */
export const kinds: Readonly<Record<ClientKind, string>> = {
  confidential: 'Confidential: it runs on a server and keeps a secret',
  public: 'Public: it runs in a browser or on a phone',
}

/**
 * What each grant lets a client do.
 */
export const grants: Readonly<Record<GrantType, string>> = {
  authorization_code: 'Sign people in',
  refresh_token: 'Keep them signed in',
  client_credentials: 'Act for itself, with nobody signed in',
}

/**
 * What each scope gives a client.
 */
export const scopes: Readonly<Record<Scope, string>> = {
  'openid': 'Know who signed in',
  'profile': 'Their name',
  'email': 'Their email address',
  'groups': 'Their groups',
  'offline_access': 'Access while they are away',
  'identity:account': 'Manage their own account',
  'identity:manage': 'Manage this Identity',
}
