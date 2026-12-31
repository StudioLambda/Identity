import { createRoot } from 'react-dom/client'
import { describe, it, vi } from 'vitest'
import { ApiProvider } from 'console:api/ApiProvider'
import { PrimaryColorPanel } from 'console:brand/PrimaryColorPanel'
import { type Session } from 'console:session'

const session: Session = {
  issuer: '',
  isAdmin: true,
  getToken: async () => 'token',
  signIn: () => new Promise(() => {}),
  signOut: () => {},
}

describe('PrimaryColorPanel', function () {
  it('shows the picked color, and goes back when nobody saves it', async function ({
    expect,
    onTestFinished,
  }) {
    const container = document.createElement('div')
    const root = createRoot(container)
    const getColor = () => document.documentElement.style.getPropertyValue('--λ-color-primary')

    document.body.append(container)
    onTestFinished(() => container.remove())
    root.render(
      <ApiProvider page="brand" session={session}>
        <PrimaryColorPanel color="#4f46e5" isFixed={false} />
      </ApiProvider>
    )

    await vi.waitFor(() => expect(getColor()).toBe('#4f46e5'))

    const input = container.querySelector('input')!
    const { set } = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!

    set!.call(input, '#0f766e')
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await vi.waitFor(() => expect(getColor()).toBe('#0f766e'))

    root.unmount()
    await vi.waitFor(() => expect(getColor()).toBe('#4f46e5'))
  })
})
