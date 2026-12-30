// @vitest-environment node
import { describe, it } from 'vitest'
import { renderToReadableStream } from 'react-dom/server'
import { Document } from 'console:components/Document'

describe.concurrent('Document on the server', function () {
  it('renders the frame with no inline script', async function ({ expect }) {
    const stream = await renderToReadableStream(<Document />)
    const html = await new Response(stream).text()

    expect(html).toContain('Identity')
    expect(html).not.toContain('<script')
  })
})
