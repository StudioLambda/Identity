import { type Client } from 'console:api/schema'

/**
 * Reads the fields of AccessFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @returns The ids of the groups whose members may use a client, or `null` for everyone.
 *
 * @example
 * await send('patch', '/clients/{client_id}', { path, body: { groups: readAccess(data) } })
 */
export function readAccess(data: FormData): Client['groups'] {
  return data.get('access') === 'groups' ? data.getAll('groups').map(String) : null
}
