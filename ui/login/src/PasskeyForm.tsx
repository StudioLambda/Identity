import { type ReactNode, useRef } from 'react'
import { KeyRound } from 'lucide-react'
import { Button, Stack } from '@studiolambda/design'

const isSupported =
  typeof globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON === 'function'

/**
 * Asks the browser for something with the options that the server made.
 */
type AskFunction = (options: unknown) => Promise<Credential | null>

/**
 * Asks the browser for a passkey that the person has.
 *
 * @param options - The options that the server made, as JSON.
 * @returns The answer of the passkey.
 *
 * @example
 * const view = <PasskeyForm action="/login/passkey" ask={getPasskey} {...props} />
 */
export function getPasskey(options: unknown) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
    options as PublicKeyCredentialRequestOptionsJSON
  )

  return navigator.credentials.get({ publicKey })
}

/**
 * Asks the browser to make a new passkey.
 *
 * @param options - The options that the server made, as JSON.
 * @returns The new passkey.
 *
 * @example
 * const view = <PasskeyForm action="/login/factor/passkey" ask={createPasskey} {...props} />
 */
export function createPasskey(options: unknown) {
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
    options as PublicKeyCredentialCreationOptionsJSON
  )

  return navigator.credentials.create({ publicKey })
}

/**
 * Asks the server for a challenge and the browser for what answers it. When
 * the server gives no challenge the answer is empty, and sending it shows
 * why.
 */
async function answer(action: string, csrf: string, ask: AskFunction) {
  const response = await fetch(`${action}/options`, {
    method: 'POST',
    body: new URLSearchParams({ csrf }),
  })

  if (!response.ok) {
    return { ceremony: '', credential: '' }
  }

  const { id, options } = await response.json()

  return { ceremony: String(id), credential: JSON.stringify(await ask(options)) }
}

/**
 * Props for the PasskeyForm component.
 */
interface PasskeyFormProps {
  /**
   * Where the answer goes on the server. The challenge comes from `options`
   * below it.
   */
  readonly action: string
  readonly csrf: string
  readonly return_to: string

  /**
   * What to ask the browser for: a passkey, or a new one.
   */
  readonly ask: AskFunction

  /**
   * `1` when an app wants a new login of somebody who is signed in.
   */
  readonly reauth?: string
  readonly children: ReactNode
}

/**
 * Renders a button that asks for a passkey, where the browser has them. The
 * form is sent like any other, so the server answers with a page.
 */
export function PasskeyForm(props: PasskeyFormProps) {
  const { action, csrf, return_to, ask, reauth, children } = props
  const reference = useRef<HTMLFormElement>(null)

  async function send() {
    const form = reference.current!

    // Nothing when the person closed the prompt, or has no passkey here. The page stays as it is.
    const answered = await answer(action, csrf, ask).catch(() => null)

    if (answered === null) {
      return
    }

    const fields = form.elements as unknown as Record<string, HTMLInputElement>

    fields.ceremony.value = answered.ceremony
    fields.credential.value = answered.credential
    form.submit()
  }

  if (!isSupported) {
    return null
  }

  return (
    <form ref={reference} method="post" action={action}>
      <input type="hidden" name="csrf" value={csrf} />
      <input type="hidden" name="return_to" value={return_to} />
      {reauth !== undefined && <input type="hidden" name="reauth" value={reauth} />}
      <input type="hidden" name="ceremony" />
      <input type="hidden" name="credential" />
      <Stack>
        <Button size="large" action={send}>
          <KeyRound size={18} />
          {children}
        </Button>
      </Stack>
    </form>
  )
}
