'use client'

import { use, useState } from 'react'
import { Field, Radio, RadioGroup, Text } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { type Client } from 'console:api/schema'
import { Choices } from 'console:clients/Choices'

/**
 * Props for the AccessFields component.
 */
interface AccessFieldsProps {
  /**
   * The ids of the groups whose members may use the client now, or `null`
   * for everyone.
   */
  readonly groups?: Client['groups']
}

/**
 * Renders the choice of who can use a client. Read it with `readAccess`.
 */
export function AccessFields({ groups = null }: AccessFieldsProps) {
  const { get } = useApi()
  const { data: all } = use(get('/groups', { query: { limit: 200 } }))
  const [isLimited, setIsLimited] = useState(groups !== null)
  const names = Object.fromEntries(all.map(({ id, name }) => [id, name]))
  // A group past the end of the list is still one of the client.
  const choices = { ...Object.fromEntries((groups ?? []).map((id) => [id, id])), ...names }

  return (
    <>
      <Field label="Who can use it" name="access">
        <RadioGroup>
          <Radio
            name="access"
            value="everyone"
            size="small"
            defaultChecked={groups === null}
            onChange={() => setIsLimited(false)}>
            Everyone who can sign in here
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
          <Choices label="Groups" name="groups" choices={choices} defaultValue={groups ?? []} />
          <Text size="small" tone="soft">
            Without a group nobody can use it.
          </Text>
        </>
      )}
    </>
  )
}
