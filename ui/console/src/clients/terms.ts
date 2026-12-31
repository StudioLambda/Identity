import { type Client, type ClientKind, type GrantType } from 'console:api/schema'

/**
 * A scope of the API.
 */
type Scope = Client['scopes'][number]

/**
 * What each kind of client is, in words.
 */
export const kinds: Readonly<Record<ClientKind, string>> = {
  confidential: 'Runs on a server, with a secret',
  public: 'Runs in a browser or on a phone',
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
