import { type ComponentType, type ReactNode } from 'react'
import {
  AppWindow,
  CircleUser,
  KeyRound,
  LogIn,
  Palette,
  ScrollText,
  Server,
  Tag,
  User,
  UserPlus,
  Users,
  Webhook,
} from 'lucide-react'
import { AccountPage } from 'console:pages/AccountPage'
import { ApiPage } from 'console:pages/ApiPage'
import { ApisPage } from 'console:pages/ApisPage'
import { AttributesPage } from 'console:pages/AttributesPage'
import { BrandPage } from 'console:pages/BrandPage'
import { ClientPage } from 'console:pages/ClientPage'
import { ClientsPage } from 'console:pages/ClientsPage'
import { EventsPage } from 'console:pages/EventsPage'
import { GroupPage } from 'console:pages/GroupPage'
import { GroupsPage } from 'console:pages/GroupsPage'
import { KeysPage } from 'console:pages/KeysPage'
import { ProviderPage } from 'console:pages/ProviderPage'
import { ProvidersPage } from 'console:pages/ProvidersPage'
import { SignUpPage } from 'console:pages/SignUpPage'
import { UserPage } from 'console:pages/UserPage'
import { UsersPage } from 'console:pages/UsersPage'
import { WebhookPage } from 'console:pages/WebhookPage'
import { WebhooksPage } from 'console:pages/WebhooksPage'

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
export const pages: readonly Page[] = [
  {
    name: 'users',
    title: 'Users',
    icon: <User size={18} />,
    isForAdmins: true,
    List: UsersPage,
    Details: UserPage,
  },
  {
    name: 'groups',
    title: 'Groups',
    icon: <Users size={18} />,
    isForAdmins: true,
    List: GroupsPage,
    Details: GroupPage,
  },
  {
    name: 'clients',
    title: 'Clients',
    icon: <AppWindow size={18} />,
    isForAdmins: true,
    List: ClientsPage,
    Details: ClientPage,
  },
  {
    name: 'apis',
    title: 'APIs',
    icon: <Server size={18} />,
    isForAdmins: true,
    List: ApisPage,
    Details: ApiPage,
  },
  {
    name: 'attributes',
    title: 'Attributes',
    icon: <Tag size={18} />,
    isForAdmins: true,
    List: AttributesPage,
  },
  {
    name: 'keys',
    title: 'Signing keys',
    icon: <KeyRound size={18} />,
    isForAdmins: true,
    List: KeysPage,
  },
  {
    name: 'events',
    title: 'Events',
    icon: <ScrollText size={18} />,
    isForAdmins: true,
    List: EventsPage,
  },
  {
    name: 'webhooks',
    title: 'Webhooks',
    icon: <Webhook size={18} />,
    isForAdmins: true,
    List: WebhooksPage,
    Details: WebhookPage,
  },
  {
    name: 'providers',
    title: 'Providers',
    icon: <LogIn size={18} />,
    isForAdmins: true,
    List: ProvidersPage,
    Details: ProviderPage,
  },
  {
    name: 'sign-up',
    title: 'Sign-up',
    icon: <UserPlus size={18} />,
    isForAdmins: true,
    List: SignUpPage,
  },
  {
    name: 'brand',
    title: 'Brand',
    icon: <Palette size={18} />,
    isForAdmins: true,
    List: BrandPage,
  },
  accountPage,
]
