'use client'

import { use } from 'react'
import { Section, Stack } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { LogoPanel } from 'console:brand/LogoPanel'
import { PrimaryColorPanel } from 'console:brand/PrimaryColorPanel'

/**
 * Renders how the public pages and the console look, and the way to change it.
 */
export function BrandPage() {
  const { get } = useApi()
  const brand = use(get('/brand', {}))

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Brand"
      description="How the sign-in pages and this console look. A change is there at once, for everyone."
      gap="huge">
      <Stack gap="large">
        <PrimaryColorPanel color={brand.primary_color} isFixed={brand.primary_color_fixed} />
        <LogoPanel logo={brand.logo_url} isFixed={brand.logo_fixed} />
      </Stack>
    </Section>
  )
}
