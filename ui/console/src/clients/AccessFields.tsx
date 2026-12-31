'use client'

import { use, useState } from 'react'
import { Field, Radio, RadioGroup, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { Choices } from 'console:clients/Choices'

/**
 * Props for the AccessFields component.
 */
interface AccessFieldsProps {
  /**
   * The ids of the groups whose members are allowed now, or `null` for
   * everyone.
   */
  readonly groups?: readonly string[] | null

  /**
   * What the groups are called in the form, and in an error of the API.
   * Defaults to `groups`.
   */
  readonly name?: string

  /**
   * The question. Defaults to that of a client, as do the next two.
   */
  readonly label?: string

  /**
   * What it means to let everyone.
   */
  readonly everyone?: string

  /**
   * What happens when no group is chosen.
   */
  readonly hint?: string
}

/**
 * Renders the choice between everyone and the members of some groups. Read it with `readAccess`.
 */
export function AccessFields({
  groups = null,
  name = 'groups',
  label = 'Who can use it',
  everyone = 'Everyone who can sign in here',
  hint = 'Without a group nobody can use it.',
}: AccessFieldsProps) {
  const { get } = useApi()
  const { data: all } = use(get('/groups', { query: { limit: 200 } }))
  const [isLimited, setIsLimited] = useState(groups !== null)
  const names = Object.fromEntries(all.map((group) => [group.id, group.name]))
  // A group past the end of the list is still one of them.
  const choices = { ...Object.fromEntries((groups ?? []).map((id) => [id, id])), ...names }

  return (
    <>
      <Field label={label} name="access">
        <RadioGroup>
          <Radio
            name="access"
            value="everyone"
            size="small"
            defaultChecked={groups === null}
            onChange={() => setIsLimited(false)}>
            {everyone}
          </Radio>
          <Radio
            name="access"
            value="groups"
            size="small"
            defaultChecked={groups !== null}
            onChange={() => setIsLimited(true)}>
            Only the members of some groups
          </Radio>
        </RadioGroup>
      </Field>
      {isLimited && (
        <>
          <Choices label="Groups" name={name} choices={choices} defaultValue={groups ?? []} />
          <Text size="small" tone="soft">
            {hint}
          </Text>
        </>
      )}
    </>
  )
}
