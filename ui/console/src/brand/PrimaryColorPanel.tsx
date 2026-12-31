'use client'

import { useEffect, useState } from 'react'
import { Alert, Button, ColorPicker, Field, Stack, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { applyColor } from 'console:brand/brand'
import { Panel } from 'console:components/Panel'

/**
 * Where the picker starts when there is no color yet.
 */
const suggestion = '#4f46e5'

/**
 * Props for the PrimaryColorPanel component.
 */
interface PrimaryColorPanelProps {
  readonly color: string | null

  /**
   * Whether it is in the settings that Identity was started with.
   */
  readonly isFixed: boolean
}

/**
 * Renders the primary color. The console has the one in the picker while it is
 * chosen, and goes back to the stored one when nobody saves it.
 */
export function PrimaryColorPanel({ color, isFixed }: PrimaryColorPanelProps) {
  const { send, refresh } = useApi()
  const [picked, setPicked] = useState(color ?? suggestion)

  useEffect(
    function () {
      applyColor(color)

      return () => applyColor(color)
    },
    [color]
  )

  function pick(next: string) {
    setPicked(next)
    applyColor(next)
  }

  async function save(next: string | null) {
    await send('patch', '/brand', { body: { primary_color: next } })
    pick(next ?? suggestion)
    applyColor(next)
    toast(next === null ? 'Back to black and white' : 'The color is saved', { status: 'success' })
    refresh()
  }

  return (
    <Panel
      title="Primary color"
      description="The main button of a page, and what is chosen. It turns darker or lighter where its text could not be read.">
      <Stack gap="medium">
        {isFixed && (
          <Alert>
            It is in the settings that Identity was started with, so it is changed there.
          </Alert>
        )}
        <Field label="Color" name="primary_color">
          <ColorPicker value={picked} onChange={pick} disabled={isFixed} />
        </Field>
        {!isFixed && (
          <Stack direction="row" gap="small">
            <Button variant="solid" action={() => report(() => save(picked))}>
              Save
            </Button>
            {color !== null && (
              <Button action={() => report(() => save(null))}>Use black and white</Button>
            )}
          </Stack>
        )}
      </Stack>
    </Panel>
  )
}
