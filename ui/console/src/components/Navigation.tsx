'use client'

import { useRef } from 'react'
import { LogOut, Search } from 'lucide-react'
import { NavigationLink, Sidebar, SidebarButton, SidebarGroup } from '@studiolambda/design'
import { type Page } from 'console:pages/pages'
import { type Session } from 'console:session'

/**
 * Props for the Navigation component.
 */
interface NavigationProps {
  readonly pages: readonly Page[]
  readonly current: Page
  readonly session: Session
}

/**
 * Renders the navigation, with the search above it and the way out below.
 */
export function Navigation({ pages, current, session }: NavigationProps) {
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
      footer={
        <SidebarButton icon={<LogOut size={18} />} onClick={session.signOut}>
          Sign out
        </SidebarButton>
      }>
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
