'use client'

import { startTransition, useState } from 'react'
import { Field, Grid, Input, Section, Select } from '@studiolambda/design'
import { SearchField } from 'console:components/SearchField'
import { usePages } from 'console:components/usePages'
import { EventTable, type EventFilters } from 'console:events/EventTable'
import { kinds, toWords } from 'console:events/kinds'

const noFilters: EventFilters = { kind: '', actor: '', subject: '', since: '' }

/**
 * Renders the record of who did what.
 */
export function EventsPage() {
  const [filters, setFilters] = useState(noFilters)
  const pages = usePages()

  function filter(change: Partial<EventFilters>) {
    startTransition(function () {
      setFilters((current) => ({ ...current, ...change }))
      pages.restart()
    })
  }

  // The API reads a moment, and the person means the start of the day where they are.
  function onSince(day: string) {
    filter({ since: day === '' ? '' : new Date(`${day}T00:00`).toISOString() })
  }

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Events"
      description="Who did what, and when."
      gap="huge">
      <Grid columns={{ base: 1, medium: 2 }} gap="medium">
        <Field label="What">
          <Select defaultValue="" onChange={(event) => filter({ kind: event.target.value })}>
            <option value="">Everything</option>
            {kinds.map((kind) => (
              <option key={kind} value={kind}>
                {toWords(kind)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Since">
          <Input type="date" onChange={(event) => onSince(event.target.value)} />
        </Field>
        <Field label="Done by">
          <SearchField label="Id of a user or client" onSearch={(actor) => filter({ actor })} />
        </Field>
        <Field label="Done to">
          <SearchField
            label="Id of a user, client, group or key"
            onSearch={(subject) => filter({ subject })}
          />
        </Field>
      </Grid>
      <EventTable filters={filters} pages={pages} />
    </Section>
  )
}
