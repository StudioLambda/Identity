'use client'

import { useLayoutEffect } from 'react'
import { Alert, Button, ErrorBoundary } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Page } from 'console:pages/pages'

/**
 * Props for the CurrentPage component.
 */
interface CurrentPageProps {
  readonly page: Page
  readonly id: string | undefined
}

/**
 * Renders a page, and a way to try again when it could not be read.
 */
export function CurrentPage({ page: { List, Details }, id }: CurrentPageProps) {
  const { refresh } = useApi()

  // A page starts at its top, once it takes the place of the one before it.
  useLayoutEffect(function () {
    window.scrollTo(0, 0)
  }, [])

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
