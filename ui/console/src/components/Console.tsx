'use client'

import { startTransition, Suspense, use, useDeferredValue, useState, ViewTransition } from 'react'
import { browser } from 'react-dom'
import { Alert, AppShell, Button, Reveal, Sidebar, Skeleton, Toaster } from '@studiolambda/design'
import { ApiProvider } from 'console:api/ApiProvider'
import { request } from 'console:api/request'
import { readBrand } from 'console:brand/brand'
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
    <AppShell width="app" gap="huge" sidebar={<Sidebar brand={<Skeleton />} />}>
      <PageSkeleton />
    </AppShell>
  )
}

/**
 * Reads who is signed in, for the navigation. It works without them when they
 * cannot be read.
 */
function readPerson(session: Session) {
  return request(session, 'get', '/account', {}).catch(() => undefined)
}

let firstPerson: ReturnType<typeof readPerson> | undefined

/**
 * Reads who is signed in once until the shell is on screen. It is outside of
 * React for the same reason as the visits in ApiProvider: state that waits
 * before it was ever on screen is thrown away, and would be read again.
 */
function getFirstPerson(session: Session) {
  firstPerson ??= readPerson(session)

  return firstPerson
}

let firstBrand: ReturnType<typeof readBrand> | undefined

/**
 * Reads the brand once until the shell is on screen, for the same reason.
 */
function getFirstBrand(session: Session) {
  firstBrand ??= readBrand(session)

  return firstBrand
}

/**
 * Props for the Shell component.
 */
interface ShellProps {
  readonly session: Session
}

/**
 * Renders the pages that the person has.
 *
 * The navigation shows a new address at once. The page follows it once its
 * data is here, and the one before it stays until then.
 */
function Shell({ session }: ShellProps) {
  const route = useRoute()
  const { page, id, visit } = useDeferredValue(route)
  const [person, setPerson] = useState(() => getFirstPerson(session))
  const [brand, setBrand] = useState(() => getFirstBrand(session))
  const allowed = pages.filter(({ isForAdmins }) => session.isAdmin || !isForAdmins)

  function toPage(name: string) {
    return allowed.find((page) => page.name === name) ?? accountPage
  }

  function refresh() {
    startTransition(function () {
      setPerson(readPerson(session))
      setBrand(readBrand(session))
    })
  }

  return (
    <AppShell
      width="app"
      gap="huge"
      sidebar={
        <Navigation
          pages={allowed}
          current={toPage(route.page)}
          issuer={session.issuer}
          brand={brand}
          person={person}
          onSignOut={session.signOut}
        />
      }>
      <Reveal fallback={<PageSkeleton />}>
        <ViewTransition key={visit} default="none" enter="auto" exit="auto">
          <ApiProvider page={String(visit)} session={session} onRefresh={refresh}>
            <CurrentPage page={toPage(page)} id={id} person={person} />
          </ApiProvider>
        </ViewTransition>
      </Reveal>
      <Search pages={allowed} />
      <Toaster />
    </AppShell>
  )
}

/**
 * Renders the console of the person who is signed in, or why nobody is.
 */
function SignedIn() {
  use(browser('The console signs in from the browser.'))

  const session = use(getSession())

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

  return <Shell session={session} />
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
