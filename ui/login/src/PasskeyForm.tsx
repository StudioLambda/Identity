import { useRef } from 'react'
import { KeyRound } from 'lucide-react'
import { Button, Stack } from '@studiolambda/design'

const isSupported =
  typeof globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON === 'function'

/**
 * Asks the server for a challenge and the browser for a passkey that answers
 * it. When the server gives no challenge the answer is empty, and sending
 * it shows why.
 */
async function answer(csrf: string) {
  const response = await fetch('/login/passkey/options', {
    method: 'POST',
    body: new URLSearchParams({ csrf }),
  })

  if (!response.ok) {
    return { ceremony: '', credential: '' }
  }

  const { id, options } = await response.json()
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
  const credential = await navigator.credentials.get({ publicKey })

  return { ceremony: String(id), credential: JSON.stringify(credential) }
}

/**
 * Props for the PasskeyForm component.
 */
interface PasskeyFormProps {
  readonly csrf: string
  readonly return_to: string
}

/**
 * Renders the button that signs in with a passkey, where the browser has
 * them. The form is sent like any other, so the server answers with a page.
 */
export function PasskeyForm({ csrf, return_to }: PasskeyFormProps) {
  const reference = useRef<HTMLFormElement>(null)

  async function signIn() {
    const form = reference.current!

    // Nothing when the person closed the prompt, or has no passkey here. The page stays as it is.
    const answered = await answer(csrf).catch(() => null)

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
    <form ref={reference} method="post" action="/login/passkey">
      <input type="hidden" name="csrf" value={csrf} />
      <input type="hidden" name="return_to" value={return_to} />
      <input type="hidden" name="ceremony" />
      <input type="hidden" name="credential" />
      <Stack>
        <Button size="large" action={signIn}>
          <KeyRound size={18} />
          Sign in with a passkey
        </Button>
      </Stack>
    </form>
  )
}
