import { CommandPalette } from '@studiolambda/design'
import { type Page } from 'console:pages/pages'

/**
 * Props for the Search component.
 */
interface SearchProps {
  readonly pages: readonly Page[]
}

/**
 * Renders the search over the pages, which Ctrl K or ⌘ K opens.
 */
export function Search({ pages }: SearchProps) {
  return (
    <CommandPalette
      id="search"
      title="Search"
      searchLabel="Search all pages"
      emptyLabel="No page has that name"
      shortcut="k"
      groups={[
        {
          title: 'Pages',
          commands: pages.map(({ name, title }) => ({ label: title, href: `#${name}` })),
        },
      ]}
    />
  )
}
