'use client'

import { startTransition, useEffect, useRef } from 'react'
import { Search } from 'lucide-react'
import { Input } from '@studiolambda/design'

/**
 * How long someone pauses before the search runs, in milliseconds.
 */
const pause = 250

/**
 * Props for the SearchField component.
 */
interface SearchFieldProps {
  /**
   * What it searches, such as `Search by name or email`.
   */
  readonly label: string

  /**
   * Called with the text in a transition, once the person stops typing.
   */
  readonly onSearch: (text: string) => void
}

/**
 * Renders a search over a list that the API filters.
 */
export function SearchField({ label, onSearch }: SearchFieldProps) {
  const timer = useRef<number>(undefined)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  function onChange(text: string) {
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(function () {
      startTransition(() => onSearch(text.trim()))
    }, pause)
  }

  return (
    <Input
      type="search"
      icon={<Search size={18} />}
      aria-label={label}
      placeholder={label}
      onChange={(event) => onChange(event.target.value)}
    />
  )
}
