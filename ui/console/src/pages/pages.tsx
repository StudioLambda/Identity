import { type ComponentType, type ReactNode } from 'react'
import { CircleUser } from 'lucide-react'
import { AccountPage } from 'console:pages/AccountPage'

/**
 * Props that every page takes.
 */
export interface PageProps {
  /**
   * The id in the address, or an empty text on a page that has none.
   */
  readonly id: string
}

/**
 * A page of the console.
 */
export interface Page {
  /**
   * The first part of its address.
   */
  readonly name: string

  /**
   * Its name in the navigation and the search.
   */
  readonly title: string

  /**
   * Its icon in the navigation.
   */
  readonly icon: ReactNode

  /**
   * Whether only those who manage this Identity have it.
   */
  readonly isForAdmins: boolean

  /**
   * The page itself.
   */
  readonly List: ComponentType

  /**
   * The page of one entry, when the page is a list.
   */
  readonly Details?: ComponentType<PageProps>
}

/**
 * The page of the person who is signed in, which everybody has.
 */
export const accountPage: Page = {
  name: 'account',
  title: 'Account',
  icon: <CircleUser size={18} />,
  isForAdmins: false,
  List: AccountPage,
}

/**
 * Every page, in the order of the navigation.
 */
export const pages: readonly Page[] = [accountPage]
