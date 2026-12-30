import { AppShell, Section, Sidebar } from '@studiolambda/design'

/**
 * Renders the frame of the console.
 */
export function Console() {
  return (
    <AppShell width="app" gap="huge" sidebar={<Sidebar brand={<a href="#account">Identity</a>} />}>
      <Section level={1} titleSize="heading" title="Account" />
    </AppShell>
  )
}
