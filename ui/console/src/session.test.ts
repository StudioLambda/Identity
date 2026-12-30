import { describe, it, vi, type TestContext } from 'vitest'
import { startSession } from 'console:session'

const issuer = 'https://id.example.com'

/**
 * Stands in for the server and the browser. Each token answer is used once,
 * in order.
 */
function setUp(
  { onTestFinished }: Pick<TestContext, 'onTestFinished'>,
  { search = '', tokens = [] }: { search?: string; tokens?: readonly object[] } = {}
) {
  const requests: URLSearchParams[] = []
  const answers = [...tokens]
  const assign = vi.fn<(address: URL) => void>()

  vi.stubGlobal('location', {
    origin: issuer,
    pathname: '/console/',
    search,
    hash: '#users',
    assign,
  })
  vi.stubGlobal('history', { replaceState: vi.fn<History['replaceState']>() })
  vi.stubGlobal('fetch', async function (address: string, init?: RequestInit) {
    if (address === 'config.json') {
      return Response.json({ issuer: '' })
    }

    if (address.endsWith('openid-configuration')) {
      return Response.json({
        issuer,
        authorization_endpoint: `${issuer}/oauth/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        end_session_endpoint: `${issuer}/oauth/logout`,
      })
    }

    requests.push(init?.body as URLSearchParams)

    const answer = answers.shift()

    return answer === undefined
      ? Response.json({ error: 'invalid_grant' }, { status: 400 })
      : Response.json(answer)
  })

  onTestFinished(function () {
    vi.unstubAllGlobals()
    sessionStorage.clear()
  })

  return { requests, assign }
}

function toAnswer(name: string, more: object = {}) {
  return {
    access_token: `${name}-access`,
    refresh_token: `${name}-refresh`,
    id_token: `${name}-id`,
    scope: 'openid identity:account identity:manage',
    expires_in: 300,
    ...more,
  }
}

const returned = `?code=abc&state=known&iss=${encodeURIComponent(issuer)}`

function rememberLogin() {
  const login = { state: 'known', verifier: 'secret', hash: '#users' }

  sessionStorage.setItem('identity:login', JSON.stringify(login))
}

describe('startSession', function () {
  it('sends the browser to the login page with a challenge', async function ({
    expect,
    onTestFinished,
  }) {
    const { assign } = setUp({ onTestFinished })

    void startSession()

    await vi.waitFor(() => expect(assign).toHaveBeenCalled())

    const address = assign.mock.calls[0]?.[0]
    const login = JSON.parse(sessionStorage.getItem('identity:login') ?? '')

    expect(address?.pathname).toBe('/oauth/authorize')
    expect(address?.searchParams.get('redirect_uri')).toBe(`${issuer}/console/`)
    expect(address?.searchParams.get('code_challenge')).toHaveLength(43)
    expect(address?.searchParams.get('code_challenge')).not.toBe(login.verifier)
    expect(address?.searchParams.get('state')).toBe(login.state)
  })

  it('trades the code and stores no token', async function ({ expect, onTestFinished }) {
    const { requests } = setUp(
      { onTestFinished },
      { search: returned, tokens: [toAnswer('first')] }
    )

    rememberLogin()

    const session = await startSession()

    expect(await session.getToken()).toBe('first-access')
    expect(session.isAdmin).toBe(true)
    expect(requests[0]?.get('code_verifier')).toBe('secret')
    expect(history.replaceState).toHaveBeenCalledWith(null, '', '/console/#users')
    expect(sessionStorage).toHaveLength(0)
    expect(localStorage).toHaveLength(0)
    expect(document.cookie).toBe('')
  })

  it('knows who does not manage', async function ({ expect, onTestFinished }) {
    const answer = toAnswer('first', { scope: 'openid identity:account' })

    setUp({ onTestFinished }, { search: returned, tokens: [answer] })
    rememberLogin()

    const session = await startSession()

    expect(session.isAdmin).toBe(false)
  })

  it('refuses the answer of a login that was not started here', async function ({
    expect,
    onTestFinished,
  }) {
    const { requests } = setUp({ onTestFinished }, { search: returned.replace('known', 'other') })

    rememberLogin()

    await expect(startSession()).rejects.toThrow('not started here')
    expect(requests).toHaveLength(0)
  })

  it('refreshes once for requests at the same time', async function ({ expect, onTestFinished }) {
    const tokens = [toAnswer('first', { expires_in: 1 }), toAnswer('second')]
    const { requests } = setUp({ onTestFinished }, { search: returned, tokens })

    rememberLogin()

    const session = await startSession()
    const answers = await Promise.all([session.getToken(), session.getToken()])

    expect(answers).toEqual(['second-access', 'second-access'])
    expect(requests).toHaveLength(2)
    expect(requests[1]?.get('refresh_token')).toBe('first-refresh')
  })

  it('goes to the login page when the login has ended', async function ({
    expect,
    onTestFinished,
  }) {
    const tokens = [toAnswer('first', { expires_in: 1 })]
    const { assign } = setUp({ onTestFinished }, { search: returned, tokens })

    rememberLogin()

    const session = await startSession()

    void session.getToken()

    await vi.waitFor(() => expect(assign).toHaveBeenCalled())
    expect(assign.mock.calls[0]?.[0].pathname).toBe('/oauth/authorize')
  })
})
