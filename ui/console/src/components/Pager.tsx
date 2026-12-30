'use client'

import { Button, Stack } from '@studiolambda/design'
import { type Pages } from 'console:components/usePages'

/**
 * Props for the Pager component.
 */
interface PagerProps {
  /**
   * The place in the list.
   */
  readonly pages: Pages

  /**
   * The `next` of the page that shows, or `null` at the end.
   */
  readonly next: string | null
}

/**
 * Renders the way to the page before and the one after. A list with one page
 * has none. The rows stay, and the button is busy, until the page is here.
 */
export function Pager({ pages, next }: PagerProps) {
  if (pages.isFirst && next === null) {
    return null
  }

  // An action runs in a transition, so what it shows may suspend.
  async function goBack() {
    pages.goBack()
  }

  async function goOn() {
    if (next !== null) {
      pages.goOn(next)
    }
  }

  return (
    <Stack as="section" direction="row" gap="medium" aria-label="Pages">
      <Button disabled={pages.isFirst} action={goBack}>
        Previous
      </Button>
      <Button disabled={next === null} action={goOn}>
        Next
      </Button>
    </Stack>
  )
}
