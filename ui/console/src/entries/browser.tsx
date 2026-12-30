import { startTransition, type ReactNode } from 'react'
import { createFromFetch } from '@vitejs/plugin-rsc/browser'
import { hydrateRoot } from 'react-dom/client'

/**
 * Loads the payload that was written beside the page.
 */
function loadPage() {
  return createFromFetch<ReactNode>(fetch(`${import.meta.env.BASE_URL}index.rsc`))
}

const root = hydrateRoot(document, await loadPage())

if (import.meta.hot) {
  import.meta.hot.on('rsc:update', async function () {
    const page = await loadPage()

    startTransition(function () {
      root.render(page)
    })
  })
}
