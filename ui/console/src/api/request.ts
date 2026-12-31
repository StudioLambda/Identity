import { type paths, type Problem } from 'console:api/schema'
import { type Session } from 'console:session'

/**
 * The methods of the API.
 */
export type Method = 'get' | 'post' | 'put' | 'patch' | 'delete'

type Operation<Path extends keyof paths, Verb extends Method> = NonNullable<paths[Path][Verb]>

/**
 * The paths that take a method, as the contract writes them.
 *
 * @example
 * const path: PathOf<'delete'> = '/users/{user_id}'
 */
export type PathOf<Verb extends Method> = {
  [Path in keyof paths]: [Operation<Path, Verb>] extends [never] ? never : Path
}[keyof paths]

type Json<Content> = Content extends { content: { 'application/json': infer Value } }
  ? Value
  : undefined

/**
 * What a route answers with, or `undefined` when its answer is empty.
 *
 * @example
 * type Users = Answer<'/users', 'get'>
 */
export type Answer<Path extends keyof paths, Verb extends Method> =
  Operation<Path, Verb> extends { responses: infer Responses }
    ? Json<Responses[Extract<keyof Responses, 200 | 201 | 204>]>
    : never

type Part<Name extends string, Value> = [Value] extends [never]
  ? { readonly [Key in Name]?: undefined }
  : undefined extends Value
    ? { readonly [Key in Name]?: Value }
    : { readonly [Key in Name]: Value }

type Parameter<Path extends keyof paths, Verb extends Method, Name extends 'path' | 'query'> =
  Operation<Path, Verb> extends { parameters: infer Parameters }
    ? Name extends keyof Parameters
      ? Exclude<Parameters[Name], undefined>
      : never
    : never

type Body<Path extends keyof paths, Verb extends Method> =
  Operation<Path, Verb> extends { requestBody?: infer Content } ? Json<NonNullable<Content>> : never

/**
 * What a route needs: the ids in its path, its query and its body.
 *
 * @example
 * const input: Input<'/users/{user_id}/links', 'post'> = {
 *   path: { user_id: id },
 *   body: { purpose: 'invite' },
 * }
 */
export type Input<Path extends keyof paths, Verb extends Method> = Part<
  'path',
  Parameter<Path, Verb, 'path'>
> &
  Part<'query', Parameter<Path, Verb, 'query'> | undefined> &
  Part<'body', Body<Path, Verb>>

/**
 * An error whose message is written for the person, so a page may show it.
 *
 * @example
 * throw new ReadableError('No passkey was made. Try again.')
 */
export class ReadableError extends Error {}

/**
 * An answer of the API that is an error.
 *
 * @example
 * if (error instanceof ApiError && error.status === 404) {
 *   return
 * }
 */
export class ApiError extends ReadableError {
  /**
   * The HTTP status.
   */
  readonly status: number

  /**
   * What is wrong with each field of the body, by its name. An error in a
   * list is under the name of the list, and one of a part of an entry is
   * under all of it, such as `scopes/0/name`.
   */
  readonly fields: Readonly<Record<string, string>>

  constructor({ status, title, detail, errors = [] }: Problem) {
    super(toSentence(detail ?? title))
    this.status = status
    this.fields = Object.fromEntries(
      // The first error of a list is the one that stays.
      errors
        .toReversed()
        .map((error) => [error.field.replace(/\/\d+$/, ''), toSentence(error.detail)])
    )
  }
}

function toSentence(text: string) {
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}`
}

/**
 * Fills the ids into a path, and adds the query. Empty values are left out.
 *
 * @param path - A path as the contract writes it.
 * @param input - The ids and the query.
 * @returns The address below `/api/v1`.
 *
 * @example
 * toAddress('/users/{user_id}', { path: { user_id: '1' } }) // '/users/1'
 */
export function toAddress(
  path: string,
  input: {
    readonly path?: Readonly<Record<string, string>>
    readonly query?: Readonly<Record<string, string | number | undefined>>
  }
) {
  const filled = path.replace(/\{(\w+)\}/g, (_, name: string) =>
    encodeURIComponent(input.path?.[name] ?? '')
  )
  const entries = Object.entries(input.query ?? {})
    .filter(([, value]) => value !== undefined && value !== '')
    .map(([name, value]) => [name, String(value)])

  return entries.length === 0 ? filled : `${filled}?${new URLSearchParams(entries)}`
}

/**
 * Sends a request to the API as the person who is signed in. When their
 * login has ended, or is too old for what they do, the browser goes to the
 * login page, and the promise never settles.
 *
 * @param session - The session of the person.
 * @param method - The HTTP method.
 * @param path - A path as the contract writes it.
 * @param input - What goes into the path, the query and the body.
 * @returns The answer. Rejects with an ApiError when it is an error.
 *
 * @example
 * const user = await request(session, 'get', '/users/{user_id}', { path: { user_id: id } })
 */
export async function request<Verb extends Method, Path extends PathOf<Verb>>(
  session: Session,
  method: Verb,
  path: Path,
  input: Input<Path, Verb>
): Promise<Answer<Path, Verb>> {
  const body: unknown = input.body
  const response = await fetch(`${session.issuer}/api/v1${toAddress(path, input)}`, {
    method: method.toUpperCase(),
    headers: {
      authorization: `Bearer ${await session.getToken()}`,
      ...(body !== undefined && { 'content-type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  if (response.status === 401) {
    return session.signIn()
  }

  if (response.headers.get('content-type')?.startsWith('application/problem+json')) {
    const problem: Problem = await response.json()

    // Somebody without a password proves who they are with a new login, and then does it again.
    if (problem.type === 'urn:identity:problem:login-required') {
      return session.signIn({ isFresh: true })
    }

    throw new ApiError(problem)
  }

  if (!response.ok) {
    throw new Error(`Identity answered with ${response.status}`)
  }

  const answer: unknown = response.status === 204 ? undefined : await response.json()

  return answer as Answer<Path, Verb>
}
