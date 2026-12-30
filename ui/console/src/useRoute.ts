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

  /**
   * How many addresses came before this one, which tells two visits of the
   * same page apart.
   */
  readonly visit: number
}

let hash: string | undefined
let route: Route = { page: 'account', id: undefined, visit: 0 }

function subscribe(onChange: () => void) {
  window.addEventListener('hashchange', onChange)

  return () => window.removeEventListener('hashchange', onChange)
}

/**
 * Reads the address. It gives the same object until the address changes, as
 * React needs from a store.
 */
function getRoute() {
  if (hash !== window.location.hash) {
    hash = window.location.hash

    const [page = '', id] = hash.slice(1).split('/')

    route = {
      page: page === '' ? 'account' : page,
      id: id && decodeURIComponent(id),
      visit: route.visit + 1,
    }
  }

  return route
}

/**
 * Reads the page from the hash of the address. The console is one file, so
 * that any static host can serve it, and it keeps its tokens in memory, which
 * a new document would lose.
 *
 * @returns The page, which is the account when the address names none.
 *
 * @example
 * const { page, id } = useRoute() // 'users' and '1' for #users/1
 */
export function useRoute(): Route {
  return useSyncExternalStore(subscribe, getRoute, () => route)
}
