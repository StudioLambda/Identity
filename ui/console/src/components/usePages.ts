'use client'

import { useState } from 'react'

/**
 * Where the reader is in a list that the API gives page by page.
 */
export interface Pages {
  /**
   * What to send as `after`, or `undefined` on the first page.
   */
  readonly after: string | undefined

  /**
   * Whether this is the first page.
   */
  readonly isFirst: boolean

  /**
   * Goes to the page that starts after a cursor, the `next` of this one.
   */
  readonly goOn: (next: string) => void

  /**
   * Goes to the page before this one.
   */
  readonly goBack: () => void

  /**
   * Goes to the first page, such as when a filter changes.
   */
  readonly restart: () => void
}

/**
 * Keeps the place in a list. The API only knows the next page, so this
 * remembers the way back.
 *
 * @example
 * const pages = usePages()
 * const list = use(get('/users', { query: { after: pages.after } }))
 */
export function usePages(): Pages {
  const [cursors, setCursors] = useState<readonly string[]>([])

  return {
    after: cursors.at(-1),
    isFirst: cursors.length === 0,
    goOn: (next) => setCursors((current) => [...current, next]),
    goBack: () => setCursors((current) => current.slice(0, -1)),
    restart: () => setCursors([]),
  }
}
