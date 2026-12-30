'use client'

import { createContext, use } from 'react'
import { type Answer, type Input, type Method, type PathOf } from 'console:api/request'
import { type Session } from 'console:session'

/**
 * The API, for the pages.
 */
export interface Api {
  /**
   * The session of the person who is signed in.
   */
  readonly session: Session

  /**
   * Reads something. The same request gives the same promise until `refresh`
   * or another page, so a component can pass it to `use`.
   */
  readonly get: <Path extends PathOf<'get'>>(
    path: Path,
    input: Input<Path, 'get'>
  ) => Promise<Answer<Path, 'get'>>

  /**
   * Changes something. Rejects with an ApiError when the API refuses.
   */
  readonly send: <Verb extends Exclude<Method, 'get'>, Path extends PathOf<Verb>>(
    method: Verb,
    path: Path,
    input: Input<Path, Verb>
  ) => Promise<Answer<Path, Verb>>

  /**
   * Reads everything on the page again. What is there stays until the new
   * data arrives.
   */
  readonly refresh: () => void
}

export const ApiContext = createContext<Api | undefined>(undefined)

/**
 * Returns the API of the page.
 *
 * @example
 * const { get } = useApi()
 * const account = use(get('/account', {}))
 */
export function useApi() {
  const api = use(ApiContext)

  if (api === undefined) {
    throw new Error('useApi requires an <ApiProvider> parent')
  }

  return api
}
