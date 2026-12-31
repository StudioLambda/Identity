import { type Api, type Attribute, type ClientKind, type GrantType } from 'console:api/schema'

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
  'authorization_code': 'Sign people in',
  'refresh_token': 'Keep them signed in',
  'client_credentials': 'Act for itself, with nobody signed in',
  'urn:ietf:params:oauth:grant-type:device_code':
    'Sign people in on a device with no browser, such as a television or a terminal',
  'urn:ietf:params:oauth:grant-type:token-exchange':
    'Call another API for the person who called it. Only when it is trusted',
}

/**
 * What each scope of Identity itself gives a client.
 */
export const scopes: Readonly<Record<string, string>> = {
  'openid': 'Know who signed in',
  'profile': 'Their name',
  'email': 'Their email address',
  'groups': 'Their groups',
  'offline_access': 'Access while they are away',
  'identity:account': 'Manage their own account',
  'identity:manage': 'Manage this Identity',
}

/**
 * Says what a scope gives a client.
 *
 * @param scope - A scope of Identity, of an API or of an attribute.
 * @param apis - The APIs that are registered.
 * @param attributes - What is kept about people.
 * @returns What it means, or its name when nothing here has it.
 *
 * @example
 * describeScope('orders:read', apis, attributes) // 'See your orders (Orders)'
 */
export function describeScope(
  scope: string,
  apis: readonly Api[],
  attributes: readonly Attribute[]
) {
  const api = apis.find((api) => api.scopes.some(({ name }) => name === scope))
  const description = api?.scopes.find(({ name }) => name === scope)?.description

  if (description === undefined) {
    const attribute = attributes.find(({ name }) => name === scope)

    return scopes[scope] ?? attribute?.description ?? scope
  }

  return `${description} (${api?.name})`
}
