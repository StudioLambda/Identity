/**
 * The names of the browsers, each before those that also claim its name.
 */
const browsers = [
  ['Edge', /Edg\w*\//],
  ['Opera', /OPR\//],
  ['Firefox', /Firefox\/|FxiOS\//],
  ['Chrome', /Chrome\/|CriOS\//],
  ['Safari', /Safari\//],
] as const

const systems = [
  ['iPhone', /iPhone/],
  ['iPad', /iPad/],
  ['Android', /Android/],
  ['Windows', /Windows/],
  ['macOS', /Mac OS X/],
  ['Linux', /Linux/],
] as const

/**
 * Says which browser a `User-Agent` names, for people.
 *
 * @param userAgent - The header, which may be empty.
 * @returns Such as `Firefox on Linux`, or `Unknown browser`.
 *
 * @example
 * describeBrowser(session.user_agent)
 */
export function describeBrowser(userAgent: string) {
  const browser = browsers.find(([, pattern]) => pattern.test(userAgent))?.[0]
  const system = systems.find(([, pattern]) => pattern.test(userAgent))?.[0]

  if (browser === undefined) {
    return 'Unknown browser'
  }

  return system === undefined ? browser : `${browser} on ${system}`
}

/**
 * Tells whether a `User-Agent` is that of a phone.
 *
 * @param userAgent - The header, which may be empty.
 *
 * @example
 * isPhone(session.user_agent)
 */
export function isPhone(userAgent: string) {
  return /iPhone|Android.*Mobile/.test(userAgent)
}
