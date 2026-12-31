'use client'

import { Suspense, useRef } from 'react'
import { Search } from 'lucide-react'
import {
  NavigationLink,
  Sidebar,
  SidebarButton,
  SidebarGroup,
  Skeleton,
} from '@studiolambda/design'
import { type Page } from 'console:pages/pages'
import { type Account, type Brand } from 'console:api/schema'
import { Logo } from 'console:components/Logo'
import { Person } from 'console:components/Person'

/**
 * Props for the Navigation component.
 */
interface NavigationProps {
  readonly pages: readonly Page[]
  readonly current: Page
  readonly issuer: string
  readonly brand: Promise<Brand | undefined>
  readonly person: Promise<Account | undefined>
  readonly onSignOut: () => void
}

/**
 * Renders the navigation, with the search above it and the person below.
 */
export function Navigation(props: NavigationProps) {
  const { pages, current, issuer, brand, person, onSignOut } = props
  const sidebar = useRef<HTMLElement>(null)

  return (
    <Sidebar
      ref={sidebar}
      brand={
        <a href="#account">
          <Suspense fallback={<Skeleton />}>
            <Logo issuer={issuer} brand={brand} />
          </Suspense>
        </a>
      }
      actions={
        <SidebarButton icon={<Search size={18} />} command="show-modal" commandFor="search">
          Search
        </SidebarButton>
      }
      footer={<Person person={person} onSignOut={onSignOut} />}>
      <SidebarGroup>
        {pages.map((page) => (
          <NavigationLink
            key={page.name}
            href={`#${page.name}`}
            icon={page.icon}
            aria-current={page === current ? 'page' : undefined}
            // On a phone it is a sheet, which a new page does not close by itself.
            onClick={() => sidebar.current?.hidePopover()}>
            {page.title}
          </NavigationLink>
        ))}
      </SidebarGroup>
    </Sidebar>
  )
}
