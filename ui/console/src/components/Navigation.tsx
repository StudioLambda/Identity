'use client'

import { useRef } from 'react'
import { Search } from 'lucide-react'
import { NavigationLink, Sidebar, SidebarButton, SidebarGroup } from '@studiolambda/design'
import { type Page } from 'console:pages/pages'
import { type Account } from 'console:api/schema'
import { Person } from 'console:components/Person'

/**
 * Props for the Navigation component.
 */
interface NavigationProps {
  readonly pages: readonly Page[]
  readonly current: Page
  readonly person: Promise<Account | undefined>
  readonly onSignOut: () => void
}

/**
 * Renders the navigation, with the search above it and the person below.
 */
export function Navigation({ pages, current, person, onSignOut }: NavigationProps) {
  const sidebar = useRef<HTMLElement>(null)

  return (
    <Sidebar
      ref={sidebar}
      brand={<a href="#account">Identity</a>}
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
