'use client'

import { use, useState } from 'react'
import {
  Alert,
  Button,
  Field,
  Radio,
  RadioGroup,
  Section,
  Stack,
  TagInput,
  toast,
} from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { type SignUp } from 'console:api/schema'
import { Panel } from 'console:components/Panel'

/**
 * Who can make an account, in the order of the choice.
 */
const modes = [
  { value: 'closed', label: 'Only people you invite' },
  { value: 'domains', label: 'Anyone with an address at certain domains' },
  { value: 'open', label: 'Anyone' },
] as const

/**
 * Says why the choice cannot be made here, if it cannot.
 */
function toObstacle(signUp: SignUp, canSendEmail: boolean) {
  if (signUp.fixed) {
    return 'It is in the settings that Identity was started with, so it is changed there.'
  }

  if (!canSendEmail) {
    return 'People prove their address by email, and this deployment has no mail server in its settings.'
  }

  return undefined
}

/**
 * Renders who can make an account, and the way to change it.
 */
export function SignUpPage() {
  const { get, send, refresh } = useApi()
  // Started together, so that they do not wait for each other.
  const reading = get('/sign-up', {})
  const readingInstance = get('/instance', {})
  const signUp = use(reading)
  const { can_send_email } = use(readingInstance)
  const [mode, setMode] = useState(signUp.mode)
  const [domains, setDomains] = useState<readonly string[]>(signUp.domains)
  const obstacle = toObstacle(signUp, can_send_email)

  async function save() {
    await send('patch', '/sign-up', {
      body: mode === 'domains' ? { mode, domains: [...domains] } : { mode },
    })
    toast('Saved', { status: 'success' })
    refresh()
  }

  return (
    <Section
      level={1}
      titleSize="heading"
      title="Sign-up"
      description="Who can make an account. New people are in no group until you add them."
      gap="huge">
      <Panel title="Who can make an account">
        <Stack gap="large">
          {obstacle !== undefined && <Alert>{obstacle}</Alert>}
          <Field name="mode">
            <RadioGroup aria-label="Who can make an account" disabled={obstacle !== undefined}>
              {modes.map(({ value, label }) => (
                <Radio
                  key={value}
                  name="mode"
                  value={value}
                  checked={mode === value}
                  onChange={() => setMode(value)}>
                  {label}
                </Radio>
              ))}
            </RadioGroup>
          </Field>
          {mode === 'domains' && (
            <Field
              label="Domains"
              name="domains"
              hint="Such as example.com. Subdomains are not included.">
              <TagInput value={domains} onChange={setDomains} disabled={obstacle !== undefined} />
            </Field>
          )}
          {obstacle === undefined && (
            <Stack direction="row">
              <Button variant="solid" action={() => report(save)}>
                Save
              </Button>
            </Stack>
          )}
        </Stack>
      </Panel>
    </Section>
  )
}
