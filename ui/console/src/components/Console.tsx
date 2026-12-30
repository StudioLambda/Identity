'use client'

import { Suspense, use } from 'react'
import { browser } from 'react-dom'
import { Alert, AppShell, Button, Sidebar, Toaster } from '@studiolambda/design'
import { ApiProvider } from 'console:api/ApiProvider'
import { CurrentPage } from 'console:components/CurrentPage'
import { Navigation } from 'console:components/Navigation'
import { PageSkeleton } from 'console:components/PageSkeleton'
import { Search } from 'console:components/Search'
import { accountPage, pages } from 'console:pages/pages'
import { startSession, type Session } from 'console:session'
import { useRoute } from 'console:useRoute'

let starting: Promise<Session | Error> | undefined

/**
 * Signs the person in, once for each visit.
 */
function getSession() {
  starting ??= startSession().catch((error: unknown) =>
    error instanceof Error ? error : new Error(String(error))
  )

  return starting
}

/**
 * Renders the frame with the shape of a page, until the person is signed in.
 */
function Waiting() {
  return (
    <AppShell width="app" gap="huge" sidebar={<Sidebar brand="Identity" />}>
      <PageSkeleton />
    </AppShell>
  )
}

/**
 * Renders the pages that the person has.
 */
function SignedIn() {
  use(browser('The console signs in from the browser.'))

  const session = use(getSession())
  const { page, id } = useRoute()

  if (session instanceof Error) {
    return (
      <AppShell width="app" gap="huge" sidebar={<Sidebar brand="Identity" />}>
        <Alert
          status="error"
          title="You are not signed in"
          actions={<Button onClick={() => location.reload()}>Sign in again</Button>}>
          {session.message}
        </Alert>
      </AppShell>
    )
  }

  const allowed = pages.filter(({ isForAdmins }) => session.isAdmin || !isForAdmins)
  const address = `${page}/${id}`
  const current = allowed.find(({ name }) => name === page) ?? accountPage

  return (
    <AppShell
      width="app"
      gap="huge"
      sidebar={<Navigation pages={allowed} current={current} session={session} />}>
      <ApiProvider key={address} page={address} session={session}>
        <CurrentPage page={current} id={id} />
      </ApiProvider>
      <Search pages={allowed} />
      <Toaster />
    </AppShell>
  )
}

/**
 * Renders the console: it signs the person in, and then shows the page that
 * the address names.
 */
export function Console() {
  return (
    <Suspense fallback={<Waiting />}>
      <SignedIn />
    </Suspense>
  )
}
