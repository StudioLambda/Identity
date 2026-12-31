import { describe, it } from 'vitest'
import { readProvider } from 'console:providers/readProvider'

function toForm(fields: Readonly<Record<string, string>>) {
  const data = new FormData()

  for (const [name, value] of Object.entries(fields)) {
    data.append(name, value)
  }

  return data
}

describe.concurrent('readProvider', function () {
  it('leaves an empty secret out, and reads a switch that is off', ({ expect }) => {
    const data = toForm({ name: 'Google', client_id: '1', client_secret: '' })

    expect(readProvider(data)).toEqual({
      name: 'Google',
      client_id: '1',
      creates_users: false,
      domains: [],
      trusts_email: false,
    })
  })

  it('reads a new secret and every domain', ({ expect }) => {
    const data = toForm({ name: 'Google', client_id: '1', client_secret: 's', creates_users: 'on' })

    data.append('domains', 'example.com')
    data.append('domains', 'example.org')

    expect(readProvider(data)).toMatchObject({
      client_secret: 's',
      creates_users: true,
      domains: ['example.com', 'example.org'],
    })
  })
})
