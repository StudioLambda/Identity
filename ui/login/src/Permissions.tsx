import { CheckList, Stack, Text } from '@studiolambda/design'

/**
 * Props for the Permissions component, as the server sends them.
 */
export interface PermissionsProps {
  /**
   * What the app will be able to do, in words.
   */
  readonly scopes: readonly string[]

  /**
   * The name of the API that the app wants to use, or `null` for none.
   */
  readonly api: string | null

  /**
   * What the app will be able to do in that API, in words.
   */
  readonly api_scopes: readonly string[]
}

/**
 * Renders what an app asks for, here and in the API it wants to use.
 */
export function Permissions({ scopes, api, api_scopes }: PermissionsProps) {
  return (
    <>
      {scopes.length > 0 && (
        <CheckList>
          {scopes.map((scope) => (
            <li key={scope}>{scope}</li>
          ))}
        </CheckList>
      )}
      {api !== null && (
        <Stack gap="small">
          <Text tone="soft">{`In ${api}:`}</Text>
          <CheckList>
            {api_scopes.length === 0 && <li>Know that it is you</li>}
            {api_scopes.map((scope) => (
              <li key={scope}>{scope}</li>
            ))}
          </CheckList>
        </Stack>
      )}
    </>
  )
}
