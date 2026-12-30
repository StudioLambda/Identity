'use client'

import { useSyncExternalStore } from 'react'

/**
 * A page of the console, and what it is about.
 */
export interface Route {
  /**
   * The name of the page, such as `users`.
   */
  readonly page: string

  /**
   * The id of what the page shows, for the page of one thing.
   */
  readonly id: string | undefined
}

function subscribe(onChange: () => void) {
  function onHashChange() {
    window.scrollTo(0, 0)
    onChange()
  }

  window.addEventListener('hashchange', onHashChange)

  return () => window.removeEventListener('hashchange', onHashChange)
}

/**
 * Reads the page from the hash of the address. The console is one file, so
 * that any static host can serve it, and it keeps its tokens in memory, which
 * a new document would lose.
 *
 * @returns The page, which is the account when the address names none.
 *
 * @example
 * const { page, id } = useRoute() // #users/1 is { page: 'users', id: '1' }
 */
export function useRoute(): Route {
  const hash = useSyncExternalStore(
    subscribe,
    () => window.location.hash,
    () => ''
  )
  const [page = '', id] = hash.slice(1).split('/')

  return { page: page === '' ? 'account' : page, id: id && decodeURIComponent(id) }
}
