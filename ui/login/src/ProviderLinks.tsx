import { Button, Separator, Stack } from '@studiolambda/design'

/**
 * A provider that signs people in, as the server sends it.
 */
export interface ProviderLink {
  readonly name: string

  /**
   * The address here that leads to it.
   */
  readonly href: string
}

/**
 * Props for the ProviderLinks component.
 */
interface ProviderLinksProps {
  readonly providers: readonly ProviderLink[]
}

/**
 * Renders a button for each provider, below the other ways to sign in, or
 * nothing when there are none.
 */
export function ProviderLinks({ providers }: ProviderLinksProps) {
  if (providers.length === 0) {
    return null
  }

  return (
    <>
      <Separator />
      <Stack gap="small">
        {providers.map(({ name, href }) => (
          <Button key={href} size="large" href={href}>
            Continue with {name}
          </Button>
        ))}
      </Stack>
    </>
  )
}
