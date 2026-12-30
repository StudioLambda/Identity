'use client'

import { startTransition, useEffect, useState, type ReactNode } from 'react'
import { ApiContext, type Api } from 'console:api/ApiContext'
import { request, toAddress } from 'console:api/request'
import { type Session } from 'console:session'

type Answers = Map<string, Promise<unknown>>

/**
 * What each page read first, outside of React. React throws the state of a
 * page away when it waits before it was ever on screen, and would read again
 * each time it goes on, for as long as the answers are faster than the screen.
 */
const visits = new Map<string, Answers>()

function getVisit(page: string) {
  const answers = visits.get(page) ?? new Map()

  visits.set(page, answers)

  return answers
}

/**
 * Props for the ApiProvider component.
 */
interface ApiProviderProps {
  readonly session: Session

  /**
   * Names the visit to the page in it. Key what is around it by the same, so
   * that each visit reads again.
   */
  readonly page: string

  /**
   * Called when what is on the page changed, for what is read outside of it.
   */
  readonly onRefresh?: () => void

  /**
   * What reads from the API.
   */
  readonly children: ReactNode
}

/**
 * Gives the API to the components in it, and keeps what they read
 * until they leave the page or `refresh` is called.
 */
export function ApiProvider({ session, page, onRefresh, children }: ApiProviderProps) {
  const [answers, setAnswers] = useState(() => getVisit(page))

  useEffect(() => () => void visits.delete(page), [page])

  const api: Api = {
    session,
    get(path, input) {
      const address = toAddress(path, input)
      const answer = answers.get(address) ?? request(session, 'get', path, input)

      answers.set(address, answer)

      return answer as ReturnType<typeof request<'get', typeof path>>
    },
    send: (method, path, input) => request(session, method, path, input),
    refresh() {
      startTransition(() => setAnswers(new Map()))
      onRefresh?.()
    },
  }

  return <ApiContext value={api}>{children}</ApiContext>
}
