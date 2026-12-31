import { describe, it } from 'vitest'
import { readAccess } from 'console:clients/readAccess'

describe.concurrent('readAccess', function () {
  it('lets everyone in, whatever groups are checked', function ({ expect }) {
    const data = new FormData()

    data.set('access', 'everyone')
    data.append('groups', 'a')

    expect(readAccess(data)).toBeNull()
  })

  it('reads every checked group, and none as nobody', function ({ expect }) {
    const data = new FormData()

    data.set('access', 'groups')

    expect(readAccess(data)).toEqual([])

    data.append('groups', 'a')
    data.append('groups', 'b')

    expect(readAccess(data)).toEqual(['a', 'b'])
  })
})
