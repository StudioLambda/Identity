'use client'

import { Alert, Button, Field, FileUpload, Stack, toast } from '@studiolambda/design'
import { useApi } from 'console:api/ApiContext'
import { report } from 'console:api/attempt'
import { Panel } from 'console:components/Panel'

/**
 * The most bytes that the API takes.
 */
const maxSize = 40 * 1024

/**
 * Props for the LogoPanel component.
 */
interface LogoPanelProps {
  /**
   * Its path, or `null` when there is none.
   */
  readonly logo: string | null

  /**
   * Whether it is in the settings that Identity was started with.
   */
  readonly isFixed: boolean
}

/**
 * Turns a file into the `data:` address that the API reads.
 */
function toAddress(file: File) {
  return new Promise<string>(function (resolve, reject) {
    const reader = new FileReader()

    reader.addEventListener('load', () => resolve(String(reader.result)))
    reader.addEventListener('error', () => reject(reader.error))
    reader.readAsDataURL(file)
  })
}

/**
 * Renders the logo, and the way to another one, which is there as soon as its
 * file is chosen.
 */
export function LogoPanel({ logo, isFixed }: LogoPanelProps) {
  const { send, refresh } = useApi()

  async function save(next: string | null) {
    await send('patch', '/brand', { body: { logo: next } })
    toast(next === null ? 'The logo is removed' : 'The logo is saved', { status: 'success' })
    refresh()
  }

  return (
    <Panel
      title="Logo"
      description="Above the sign-in, and at the top of this console. It has to show on a light and on a dark page."
      actions={
        logo !== null &&
        !isFixed && (
          <Button size="small" action={() => report(() => save(null))}>
            Remove
          </Button>
        )
      }>
      <Stack gap="medium">
        {isFixed && (
          <Alert>
            It is in the settings that Identity was started with, so it is changed there.
          </Alert>
        )}
        {!isFixed && (
          <Field
            label={logo === null ? 'Add a logo' : 'Replace it'}
            name="logo"
            hint="An SVG or a PNG of up to 40 KB">
            <FileUpload
              key={logo}
              accept="image/svg+xml,image/png"
              maxSize={maxSize}
              onChange={([file]) =>
                file !== undefined && void report(async () => save(await toAddress(file)))
              }
            />
          </Field>
        )}
      </Stack>
    </Panel>
  )
}
