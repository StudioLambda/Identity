'use client'

import { use, useLayoutEffect } from 'react'
import { Alert, Button, ErrorBoundary, Link } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Account } from 'console:api/schema'
import { type Page } from 'console:pages/pages'

/**
 * Props for the CurrentPage component.
 */
interface CurrentPageProps {
  readonly page: Page
  readonly id: string | undefined

  /**
   * Who is signed in, or nothing when they could not be read.
   */
  readonly person: Promise<Account | undefined>
}

/**
 * Renders a page, and a way to try again when it could not be read. An
 * administrator whose login has no second factor gets the way to one instead.
 */
export function CurrentPage({ page, id, person }: CurrentPageProps) {
  const { List, Details, isForAdmins } = page
  const { refresh } = useApi()
  const account = use(person)

  // A page starts at its top, once it takes the place of the one before it.
  useLayoutEffect(function () {
    window.scrollTo(0, 0)
  }, [])

  if (isForAdmins && account?.needs_second_factor) {
    return (
      <Alert
        status="warning"
        title="This page needs a second factor"
        actions={<Link href="#account">Go to your account</Link>}>
        Administrators need more than a password. Your account says how to go on.
      </Alert>
    )
  }

  return (
    <ErrorBoundary
      fallback={
        <Alert
          status="error"
          title="This page could not be loaded"
          actions={
            <Button retry onClick={refresh}>
              Try again
            </Button>
          }>
          It may be gone, or Identity did not answer.
        </Alert>
      }>
      {Details !== undefined && id !== undefined ? <Details id={id} /> : <List />}
    </ErrorBoundary>
  )
}
