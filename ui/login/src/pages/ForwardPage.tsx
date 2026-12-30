import { useEffect } from 'react'
import { Spinner } from '@studiolambda/design'
import { Page } from 'login:Page'

/**
 * How long the page stays at least, in milliseconds. Without it the page would
 * only flash.
 */
const delay = 1000

/**
 * Props for the ForwardPage component, as the server sends them.
 */
interface ForwardPageProps {
  /**
   * Where the browser goes next.
   */
  readonly location: string
}

/**
 * Renders a moment of waiting, and then sends the browser on.
 */
export function ForwardPage({ location }: ForwardPageProps) {
  useEffect(
    function () {
      const timer = setTimeout(() => window.location.replace(location), delay)

      return function () {
        clearTimeout(timer)
      }
    },
    [location]
  )

  return <Page media={<Spinner />} title="One moment" description="This takes only a second." />
}
