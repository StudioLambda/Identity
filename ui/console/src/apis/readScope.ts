import { type ApiScope } from 'console:api/schema'
import { readAccess } from 'console:clients/readAccess'

/**
 * Reads the fields of ScopeFields, as the API takes them.
 *
 * @param data - The form that has the fields.
 * @param index - The place of the scope in the list that is sent.
 * @returns The scope.
 *
 * @example
 * const scopes = [...api.scopes, readScope(data, api.scopes.length)]
 */
export function readScope(data: FormData, index: number): ApiScope {
  return {
    name: String(data.get(`scopes/${index}/name`)).trim(),
    description: String(data.get(`scopes/${index}/description`)),
    groups: readAccess(data, `scopes/${index}/groups`),
  }
}
