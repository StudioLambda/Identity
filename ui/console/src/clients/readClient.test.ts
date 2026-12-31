import { describe, it } from 'vitest'
import { readClient } from 'console:clients/readClient'

describe.concurrent('readClient', function () {
  it('reads one address from each line and every checked box', function ({ expect }) {
    const data = new FormData()

    data.set('name', 'Wiki')
    data.set('redirect_uris', ' https://a.example.com/callback \r\n\r\nhttps://b.example.com/')
    data.append('scopes', 'openid')
    data.append('scopes', 'email')
    data.set('signing_algorithm', 'RS256')
    data.set('trusted', 'on')

    expect(readClient(data)).toEqual({
      name: 'Wiki',
      redirect_uris: ['https://a.example.com/callback', 'https://b.example.com/'],
      post_logout_redirect_uris: [],
      backchannel_logout_uri: null,
      scopes: ['openid', 'email'],
      grants: [],
      signing_algorithm: 'RS256',
      trusted: true,
      requires_second_factor: false,
    })
  })
})
