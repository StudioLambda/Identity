'use client'

import { use } from 'react'
import { type Brand } from 'console:api/schema'

/**
 * Props for the Logo component.
 */
interface LogoProps {
  /**
   * Address of the Identity that has the logo.
   */
  readonly issuer: string
  readonly brand: Promise<Brand | undefined>
}

/**
 * Renders the logo of the deployment, or the name of Identity without one.
 */
export function Logo({ issuer, brand }: LogoProps) {
  const logo = use(brand)?.logo_url ?? null

  return logo === null ? 'Identity' : <img src={`${issuer}${logo}`} alt="Identity" />
}
