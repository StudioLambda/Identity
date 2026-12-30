import { useId } from 'react'
import { Checkbox, Field, Stack, Text } from '@studiolambda/design'

/**
 * Props for the Choices component.
 */
interface ChoicesProps {
  /**
   * The name of the group.
   */
  readonly label: string

  /**
   * The name of every box in the form, and of the error of the group.
   */
  readonly name: string

  /**
   * What each value means.
   */
  readonly choices: Readonly<Record<string, string>>

  /**
   * The values that are checked at first.
   */
  readonly defaultValue: readonly string[]
}

/**
 * Renders a group of boxes of which any number can be checked.
 */
export function Choices({ label, name, choices, defaultValue }: ChoicesProps) {
  const id = useId()

  return (
    <div role="group" aria-labelledby={id}>
      <Text id={id} size="small">
        {label}
      </Text>
      <Stack gap="small">
        {Object.entries(choices).map(([value, meaning]) => (
          <Checkbox
            key={value}
            name={name}
            value={value}
            size="small"
            defaultChecked={defaultValue.includes(value)}>
            {meaning}
          </Checkbox>
        ))}
        {/* It only shows the error: a Field names one control, not several. */}
        <Field name={name} />
      </Stack>
    </div>
  )
}
