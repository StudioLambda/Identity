import { type ReactNode } from 'react'
import { createFromReadableStream, getClientEntryUrl } from '@vitejs/plugin-rsc/ssr'
import { renderToReadableStream } from 'react-dom/server.edge'

/**
 * Turns the payload into HTML. It has no inline script, so that the console
 * runs under a content security policy that refuses them.
 *
 * @param payload - The React Server Components payload of the console.
 * @returns The HTML stream, once everything in it has settled.
 */
export async function renderHtml(payload: ReadableStream<Uint8Array>) {
  const root = await createFromReadableStream<ReactNode>(payload)
  const stream = await renderToReadableStream(root, { bootstrapModules: [getClientEntryUrl()] })

  await stream.allReady

  return stream
}
