import {
  CodeBlock,
  DescriptionItem,
  DescriptionList,
  Dialog,
  LocalTime,
  Stack,
  Text,
} from '@studiolambda/design'
import { type Event } from 'console:api/schema'
import { toWords } from 'console:events/kinds'

/**
 * Props for the Party component.
 */
interface PartyProps {
  readonly id: string | null
  readonly name: string | null

  /**
   * What to show when the event has nobody here.
   */
  readonly fallback: string
}

/**
 * Renders who or what is on one side of an event, with the id that the
 * filters take.
 */
function Party({ id, name, fallback }: PartyProps) {
  if (name === null) {
    return id ?? fallback
  }

  return (
    <>
      {name}
      <Text size="small" tone="soft">
        {id}
      </Text>
    </>
  )
}

/**
 * Props for the EventDetails component.
 */
interface EventDetailsProps {
  /**
   * What the button that opens it names in `commandFor`.
   */
  readonly id: string

  /**
   * The event to show, or `undefined` until one is chosen.
   */
  readonly event: Event | undefined
}

/**
 * Renders everything that is known about an event.
 */
export function EventDetails({ id, event }: EventDetailsProps) {
  return (
    <Dialog id={id} side="end" title={event === undefined ? 'Event' : toWords(event.kind)}>
      {event !== undefined && (
        <Stack gap="large">
          <DescriptionList>
            <DescriptionItem term="When">
              <LocalTime
                value={event.created_at}
                format={{ dateStyle: 'medium', timeStyle: 'medium' }}
              />
            </DescriptionItem>
            <DescriptionItem term="Done by">
              <Party id={event.actor} name={event.actor_name} fallback="Nobody known" />
            </DescriptionItem>
            <DescriptionItem term="Done to">
              <Party id={event.subject} name={event.subject_name} fallback="Nothing" />
            </DescriptionItem>
            <DescriptionItem term="Address">
              {event.address === '' ? 'Not known' : event.address}
            </DescriptionItem>
          </DescriptionList>
          {Object.keys(event.details).length > 0 && (
            <CodeBlock label="Details">{JSON.stringify(event.details, null, 2)}</CodeBlock>
          )}
        </Stack>
      )}
    </Dialog>
  )
}
