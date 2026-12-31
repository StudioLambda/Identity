import { describe, it } from 'vitest'
import { hostOf } from 'console:clients/hostOf'

describe.concurrent('hostOf', function () {
  it('names the host of an app that nobody registered', function ({ expect }) {
    expect(hostOf('https://tool.example.com/client.json')).toBe('tool.example.com')
  })

  it('has none for a registered client', function ({ expect }) {
    expect(hostOf('wiki')).toBeUndefined()
    expect(hostOf('019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40')).toBeUndefined()
  })
})
