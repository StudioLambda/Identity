import { Check, X } from 'lucide-react'
import { Page } from 'login:Page'

/**
 * Props for the DeviceDecidedPage component, as the server sends them.
 */
interface DeviceDecidedPageProps {
  readonly is_approved: boolean
}

/**
 * Renders the end of a login on a device. There is nothing left to do in
 * this browser.
 */
export function DeviceDecidedPage({ is_approved }: DeviceDecidedPageProps) {
  if (!is_approved) {
    return (
      <Page
        media={<X size={26} />}
        title="The device was not let in"
        description="You can close this page."
      />
    )
  }

  return (
    <Page
      media={<Check size={26} />}
      title="Your device is signed in"
      description="Go back to it. It goes on in a few seconds, and you can close this page."
    />
  )
}
