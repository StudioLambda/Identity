/**
 * Reads the fields of AccessFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @param name - The name that the groups have in the form. Defaults to `groups`.
 * @returns The ids of the groups whose members are allowed, or `null` for everyone.
 *
 * @example
 * await send('patch', '/clients/{client_id}', { path, body: { groups: readAccess(data) } })
 */
export function readAccess(data: FormData, name = 'groups'): string[] | null {
  return data.get('access') === 'groups' ? data.getAll(name).map(String) : null
}
