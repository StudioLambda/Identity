import { describe, it } from 'vitest'
import { readScope } from 'console:apis/readScope'

function form(entries: readonly (readonly [string, string])[]) {
  const data = new FormData()

  for (const [name, value] of entries) {
    data.append(name, value)
  }

  return data
}

describe.concurrent('readScope', function () {
  it('reads the scope at its place in the list', function ({ expect }) {
    const data = form([
      ['scopes/2/name', ' orders:refund '],
      ['scopes/2/description', 'Refund orders'],
      ['access', 'groups'],
      ['scopes/2/groups', '1'],
      ['scopes/2/groups', '2'],
    ])

    expect(readScope(data, 2)).toEqual({
      name: 'orders:refund',
      description: 'Refund orders',
      groups: ['1', '2'],
    })
  })
})
