import { type ProviderUpdate } from 'console:api/schema'

/**
 * Reads the fields of ProviderFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @returns Everything about a provider that can change. An empty secret is
 * left out, so that the one before stays.
 *
 * @example
 * await send('patch', '/providers/{provider_id}', { path, body: readProvider(data) })
 */
export function readProvider(data: FormData) {
  const secret = String(data.get('client_secret'))

  return {
    name: String(data.get('name')),
    client_id: String(data.get('client_id')),
    ...(secret !== '' && { client_secret: secret }),
    creates_users: data.has('creates_users'),
    domains: data.getAll('domains').map(String),
    trusts_email: data.has('trusts_email'),
  } satisfies ProviderUpdate
}
