import { type Brand } from 'console:api/schema'
import { request } from 'console:api/request'
import { type Session } from 'console:session'

/**
 * Colors the console. It is one CSS variable, so everything has it at once.
 *
 * @param color - Such as `#4f46e5`, or `null` for black and white.
 *
 * @example
 * applyColor('#4f46e5')
 */
export function applyColor(color: string | null) {
  const { style } = document.documentElement

  if (color === null) {
    style.removeProperty('--λ-color-primary')
  } else {
    style.setProperty('--λ-color-primary', color)
  }
}

/**
 * Reads the brand, and colors the console with it.
 *
 * @returns The brand, or `undefined` when it cannot be read: the console works without it.
 *
 * @example
 * const brand = await readBrand(session)
 */
export async function readBrand(session: Session): Promise<Brand | undefined> {
  try {
    const brand = await request(session, 'get', '/brand', {})

    applyColor(brand.primary_color)

    return brand
  } catch {
    return undefined
  }
}
