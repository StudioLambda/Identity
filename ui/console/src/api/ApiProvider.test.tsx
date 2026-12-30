import { Suspense, use } from 'react'
import { createRoot } from 'react-dom/client'
import { describe, it, vi } from 'vitest'
import { useApi } from 'console:api/ApiContext'
import { ApiProvider } from 'console:api/ApiProvider'
import { type Session } from 'console:session'

const session: Session = {
  issuer: '',
  isAdmin: true,
  getToken: async () => 'token',
  signIn: () => new Promise(() => {}),
  signOut: () => {},
}

function Email() {
  const { get } = useApi()

  return use(get('/account', {})).email
}

describe('ApiProvider', function () {
  it('reads once when the page waits before it was ever on screen', async function ({
    expect,
    onTestFinished,
  }) {
    const fetch = vi.fn<typeof globalThis.fetch>(async function () {
      await new Promise((resolve) => setTimeout(resolve, 5))

      return Response.json({ email: 'ada@example.com' })
    })

    vi.stubGlobal('fetch', fetch)
    onTestFinished(() => void vi.unstubAllGlobals())

    // The page comes in behind the promise of a login, as in the console.
    const login = new Promise<Session>((resolve) => setTimeout(() => resolve(session), 20))
    const container = document.createElement('div')

    function Page() {
      return (
        <ApiProvider page="account" session={use(login)}>
          <Suspense fallback="Reading">
            <Email />
          </Suspense>
        </ApiProvider>
      )
    }

    const root = createRoot(container)

    onTestFinished(() => root.unmount())
    root.render(
      <Suspense fallback="Signing in">
        <Page />
      </Suspense>
    )

    await vi.waitFor(() => expect(container.textContent).toBe('ada@example.com'))
    expect(fetch).toHaveBeenCalledTimes(1)
  })
})
