import { ReadableError } from 'console:api/request'

/**
 * Says why the browser made no passkey, in words for the person.
 */
function toReason(error: unknown) {
  if (error instanceof DOMException && error.name === 'InvalidStateError') {
    return 'This device already has a passkey of yours.'
  }

  return 'No passkey was made. Try again.'
}

/**
 * Asks the browser to make a passkey, which shows a prompt of the device.
 *
 * @param options - The options that Identity made, as JSON.
 * @returns What Identity needs to finish, as JSON.
 * @throws {ReadableError} When the person cancels, or the device already has one.
 *
 * @example
 * const credential = await createPasskey(registration.options)
 */
export async function createPasskey(options: Readonly<Record<string, unknown>>) {
  try {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
      options as unknown as PublicKeyCredentialCreationOptionsJSON
    )

    const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential

    return { ...credential.toJSON() }
  } catch (error) {
    throw new ReadableError(toReason(error), { cause: error })
  }
}
