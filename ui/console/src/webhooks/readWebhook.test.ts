import { describe, it } from 'vitest'
import { readWebhook } from 'console:webhooks/readWebhook'

describe.concurrent('readWebhook', function () {
  it('asks for every event without one, and reads a switch that is off', ({ expect }) => {
    const data = new FormData()

    data.append('name', 'Log')
    data.append('address', ' https://log.example.com/ ')

    expect(readWebhook(data)).toEqual({
      name: 'Log',
      address: 'https://log.example.com/',
      events: null,
      enabled: false,
    })
  })

  it('reads the events as the API names them', ({ expect }) => {
    const data = new FormData()

    data.append('enabled', 'on')
    data.append('events', 'User created')
    data.append('events', 'account_locked')

    expect(readWebhook(data)).toMatchObject({
      events: ['user_created', 'account_locked'],
      enabled: true,
    })
  })
})
