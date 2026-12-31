/**
 * The client that every Identity registers for its console.
 */
const clientId = 'identity-console'

/**
 * What the console asks for. The answer leaves out what the person may not
 * have.
 */
const scope = 'openid profile email identity:account identity:manage'

/**
 * Where a login that is under way is kept while the browser is at the login
 * page. It holds no token.
 */
const loginKey = 'identity:login'

/**
 * How long before its end a token is replaced, in milliseconds.
 */
const margin = 30_000

/**
 * The addresses that the console needs of the discovery document.
 */
interface Provider {
  readonly issuer: string
  readonly authorization_endpoint: string
  readonly token_endpoint: string
  readonly end_session_endpoint: string
}

/**
 * A login that is under way: what proves that the answer belongs to it, and
 * the page to return to.
 */
interface Login {
  readonly state: string
  readonly verifier: string
  readonly hash: string
}

/**
 * The tokens of the person. They are only ever in memory.
 */
interface Tokens {
  readonly access: string
  readonly refresh: string
  readonly id: string
  readonly scopes: readonly string[]
  readonly expiresAt: number
}

/**
 * A person who is signed in.
 *
 * @example
 * const session = await startSession()
 * const headers = { authorization: `Bearer ${await session.getToken()}` }
 */
export interface Session {
  /**
   * Address of the Identity that the console manages, with no slash at the
   * end.
   */
  readonly issuer: string

  /**
   * Whether the person manages this Identity. Everyone else only has their
   * own account.
   */
  readonly isAdmin: boolean

  /**
   * Returns an access token that is still good, and replaces it first when
   * it is about to end. When the login has ended, the browser goes to the
   * login page and the promise never settles.
   */
  readonly getToken: () => Promise<string>

  /**
   * Sends the browser to the login page, and back to this page afterwards.
   * The promise never settles. With `isFresh` it asks who they are again,
   * even while they are signed in.
   */
  readonly signIn: (options?: { readonly isFresh: boolean }) => Promise<never>

  /**
   * Ends the login, for every app that was opened with it, and leaves the
   * console.
   */
  readonly signOut: () => void
}

/**
 * Writes bytes as base64 for an address, without padding.
 */
function encode(bytes: Uint8Array<ArrayBuffer>) {
  return bytes.toBase64({ alphabet: 'base64url', omitPadding: true })
}

/**
 * Makes a value that nobody can guess.
 */
function createSecret() {
  return encode(crypto.getRandomValues(new Uint8Array(32)))
}

/**
 * Address of the console itself, which is where a login returns to.
 */
function getHome() {
  return `${location.origin}${location.pathname}`
}

/**
 * Loads a JSON document, and fails when the answer is not one.
 */
async function load<Value>(address: string): Promise<Value> {
  const response = await fetch(address)

  if (!response.ok) {
    throw new Error(`${address} answered with ${response.status}`)
  }

  return response.json()
}

/**
 * Finds the Identity that this console manages. It is the one that serves
 * the console, unless `config.json` names another.
 */
async function findProvider() {
  const { issuer } = await load<{ readonly issuer: string }>('config.json')
  const origin = issuer === '' ? location.origin : issuer

  return load<Provider>(`${origin}/.well-known/openid-configuration`)
}

/**
 * Sends the browser to the login page. It asks somebody who is signed in
 * again only with `isFresh`.
 */
async function signIn(provider: Provider, isFresh = false): Promise<never> {
  const login: Login = { state: createSecret(), verifier: createSecret(), hash: location.hash }
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(login.verifier))
  const address = new URL(provider.authorization_endpoint)

  address.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: getHome(),
    scope,
    state: login.state,
    code_challenge: encode(new Uint8Array(digest)),
    code_challenge_method: 'S256',
    ...(isFresh && { prompt: 'login' }),
  }).toString()

  sessionStorage.setItem(loginKey, JSON.stringify(login))
  location.assign(address)

  // The browser is leaving, so whoever waits for this waits until then.
  return new Promise(function () {})
}

/**
 * Trades a code or a refresh token for new tokens.
 *
 * @returns The tokens, or `undefined` when what was presented is no longer good.
 */
async function requestTokens(provider: Provider, parameters: Readonly<Record<string, string>>) {
  const response = await fetch(provider.token_endpoint, {
    method: 'POST',
    body: new URLSearchParams({ client_id: clientId, ...parameters }),
  })

  if (response.status === 400) {
    return
  }

  if (!response.ok) {
    throw new Error(`The token request was answered with ${response.status}`)
  }

  const answer = await response.json()
  const tokens: Tokens = {
    access: answer.access_token,
    refresh: answer.refresh_token,
    id: answer.id_token,
    scopes: answer.scope.split(' '),
    expiresAt: Date.now() + answer.expires_in * 1000,
  }

  return tokens
}

/**
 * Reads the answer of the login page from the address, and removes it there,
 * so that a reload does not present it again.
 *
 * @returns The code and its verifier, or `undefined` when there is no answer.
 */
function takeAnswer(issuer: string) {
  const answer = new URLSearchParams(location.search)
  const stored = sessionStorage.getItem(loginKey)
  const code = answer.get('code')
  const error = answer.get('error')

  if (code === null && error === null) {
    return
  }

  const login: Login | null = stored === null ? null : JSON.parse(stored)

  sessionStorage.removeItem(loginKey)
  history.replaceState(null, '', `${location.pathname}${login?.hash ?? ''}`)

  if (login === null || answer.get('state') !== login.state || answer.get('iss') !== issuer) {
    throw new Error('This login was not started here')
  }

  if (code === null) {
    throw new Error(answer.get('error_description') ?? `The login failed: ${error}`)
  }

  return { code, verifier: login.verifier }
}

/**
 * Signs the person in. Without an answer of the login page in the address
 * the browser goes there, and the promise never settles. While the person
 * is signed in to Identity it returns at once, with no question.
 *
 * @returns The session of the person.
 *
 * @example
 * const session = await startSession()
 */
export async function startSession(): Promise<Session> {
  const provider = await findProvider()
  const answer = takeAnswer(provider.issuer)

  if (answer === undefined) {
    return signIn(provider)
  }

  const first = await requestTokens(provider, {
    grant_type: 'authorization_code',
    code: answer.code,
    code_verifier: answer.verifier,
    redirect_uri: getHome(),
  })

  if (first === undefined) {
    throw new Error('The login took too long')
  }

  let tokens = first
  let refreshing: Promise<string> | undefined

  async function refresh() {
    const next = await requestTokens(provider, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh,
    })

    if (next === undefined) {
      return signIn(provider)
    }

    tokens = next

    return tokens.access
  }

  async function getToken() {
    if (Date.now() < tokens.expiresAt - margin) {
      return tokens.access
    }

    // A refresh token works once, and a second use ends the login. So
    // requests that need a new one at the same time share it.
    refreshing ??= refresh().finally(function () {
      refreshing = undefined
    })

    return refreshing
  }

  function signOut() {
    const address = new URL(provider.end_session_endpoint)

    address.search = new URLSearchParams({
      id_token_hint: tokens.id,
      client_id: clientId,
      post_logout_redirect_uri: getHome(),
    }).toString()

    location.assign(address)
  }

  return {
    issuer: provider.issuer,
    isAdmin: tokens.scopes.includes('identity:manage'),
    getToken,
    signIn: (options) => signIn(provider, options?.isFresh),
    signOut,
  }
}
