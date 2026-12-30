import { renderToReadableStream } from '@vitejs/plugin-rsc/rsc/server'
import { Document } from 'console:components/Document'

/**
 * Renders the console to a React Server Components payload.
 */
function renderPayload() {
  return renderToReadableStream(<Document />)
}

/**
 * Renders the console to HTML, in the environment that has the client
 * components.
 */
async function renderPage() {
  const { renderHtml } = await import.meta.viteRsc.loadModule<typeof import('./html')>('ssr')

  return renderHtml(renderPayload())
}

/**
 * Answers a request during development.
 *
 * @param request - The incoming request.
 * @returns The HTML of the console, or its payload.
 */
export default async function handler(request: Request) {
  if (new URL(request.url).pathname.endsWith('/index.rsc')) {
    return new Response(renderPayload(), {
      headers: { 'content-type': 'text/x-component;charset=utf-8' },
    })
  }

  return new Response(await renderPage(), {
    headers: { 'content-type': 'text/html;charset=utf-8' },
  })
}

/**
 * Renders the files of the static site.
 *
 * @returns Each file, with its path relative to the output folder.
 */
export async function renderFiles() {
  return [
    { path: 'index.html', body: await new Response(await renderPage()).text() },
    { path: 'index.rsc', body: await new Response(renderPayload()).text() },
  ]
}

if (import.meta.hot) {
  import.meta.hot.accept()
}
