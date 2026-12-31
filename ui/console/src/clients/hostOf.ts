import { type Client } from 'console:api/schema'

/**
 * Returns the host that vouches for an app that nobody registered, whose id
 * is the address of its description. Its name is only what it says.
 *
 * @param clientId - The id of the client.
 * @returns The host, or `undefined` when an administrator registered it.
 *
 * @example
 * hostOf('https://tool.example.com/client.json') // 'tool.example.com'
 */
export function hostOf(clientId: Client['id']) {
  return URL.canParse(clientId) ? new URL(clientId).host : undefined
}
