import { type ClientUpdate } from 'console:api/schema'

/**
 * Splits a text with one address on each line.
 */
function toLines(value: FormDataEntryValue | null) {
  return String(value ?? '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

/**
 * Reads the fields of ClientFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @returns Everything about a client that can change.
 *
 * @example
 * await send('patch', '/clients/{client_id}', { path, body: readClient(data) })
 */
export function readClient(data: FormData) {
  return {
    name: String(data.get('name')),
    redirect_uris: toLines(data.get('redirect_uris')),
    post_logout_redirect_uris: toLines(data.get('post_logout_redirect_uris')),
    // An empty one turns it off.
    backchannel_logout_uri: String(data.get('backchannel_logout_uri') ?? '').trim() || null,
    scopes: data.getAll('scopes') as ClientUpdate['scopes'],
    grants: data.getAll('grants') as ClientUpdate['grants'],
    signing_algorithm: data.get('signing_algorithm') as ClientUpdate['signing_algorithm'],
    trusted: data.has('trusted'),
    requires_second_factor: data.has('requires_second_factor'),
  } satisfies ClientUpdate
}
