'use client'

import { use, useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { Button, Item, LocalTime, Table, TableRows } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Event } from 'console:api/schema'
import { Pager } from 'console:components/Pager'
import { type Pages } from 'console:components/usePages'
import { EventDetails } from 'console:events/EventDetails'
import { toWords } from 'console:events/kinds'

/**
 * What the events are narrowed to. An empty text leaves a filter out.
 *
 * @example
 * const filters: EventFilters = { kind: 'login_failed', actor: '', subject: '', since: '' }
 */
export interface EventFilters {
  /**
   * What happened.
   */
  readonly kind: string

  /**
   * The id of who did it.
   */
  readonly actor: string

  /**
   * The id of what it was done to.
   */
  readonly subject: string

  /**
   * The first moment, as RFC 3339.
   */
  readonly since: string
}

/**
 * Names what an event was done to. A key only has a long id, which the
 * details show.
 */
function toSubject({ kind, subject, subject_name: name }: Event) {
  return kind.startsWith('key_') ? 'Signing key' : (name ?? subject)
}

/**
 * Props for the EventTable component.
 */
interface EventTableProps {
  readonly filters: EventFilters
  readonly pages: Pages
}

/**
 * Renders a page of events, the newest first.
 */
export function EventTable({ filters, pages }: EventTableProps) {
  const { get } = useApi()
  const [open, setOpen] = useState<Event>()
  const { data: events, next } = use(get('/events', { query: { ...filters, after: pages.after } }))

  const rows = events.map((event) => ({
    id: event.id,
    cells: (
      <>
        <th scope="row">{toWords(event.kind)}</th>
        <td>{event.actor_name ?? event.actor ?? 'Nobody known'}</td>
        <td>{toSubject(event)}</td>
        <td data-numeric>
          <LocalTime value={event.created_at} />
        </td>
        <td data-numeric>
          <Button
            size="small"
            label={`Details of ${toWords(event.kind)}`}
            icon={<ChevronRight size={18} />}
            command="show-modal"
            commandFor="event"
            onClick={() => setOpen(event)}
          />
        </td>
      </>
    ),
  }))

  return (
    <>
      <Table size="small" caption="Events, the newest first" hideCaption rows={rows}>
        <thead>
          <tr>
            <th scope="col">What</th>
            <th scope="col">Done by</th>
            <th scope="col">Done to</th>
            <th scope="col" data-numeric>
              When
            </th>
            <th scope="col" aria-label="Details" />
          </tr>
        </thead>
        <TableRows
          empty={
            <Item
              direction="column"
              title="Nothing found"
              description="Try fewer filters, or an earlier day."
            />
          }
        />
      </Table>
      <Pager pages={pages} next={next} />
      <EventDetails id="event" event={open} />
    </>
  )
}
