import { toast } from '@studiolambda/design'
import { ApiError, ReadableError } from 'console:api/request'

/**
 * What went wrong with a form, by the name of the field. What belongs to no
 * field is under `form`.
 */
export type FormErrors = Readonly<Record<string, string>>

/**
 * Says what went wrong, in words for the person.
 */
function toMessage(error: unknown) {
  return error instanceof ReadableError ? error.message : 'Identity did not answer. Try again.'
}

/**
 * Runs what a form does, and turns a failure into the errors of the form.
 *
 * @param run - Sends the form.
 * @returns The errors, which are empty when it worked.
 *
 * @example
 * const errors = await attempt(() => send('post', '/groups', { body: { name } }))
 */
export async function attempt(run: () => Promise<unknown>): Promise<FormErrors> {
  try {
    await run()

    return {}
  } catch (error) {
    if (error instanceof ApiError && Object.keys(error.fields).length > 0) {
      return error.fields
    }

    return { form: toMessage(error) }
  }
}

/**
 * Runs what a button does, and says in a toast when it failed.
 *
 * @param run - Does the work.
 *
 * @example
 * const view = <Button action={() => report(() => endSession(id))}>End</Button>
 */
export async function report(run: () => Promise<unknown>) {
  const { form, ...fields } = await attempt(run)
  const message = form ?? Object.values(fields)[0]

  if (message !== undefined) {
    toast(message, { status: 'error', duration: 8000 })
  }
}
