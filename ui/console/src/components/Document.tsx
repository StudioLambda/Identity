import '@studiolambda/design/styles.css'
import { Console } from 'console:components/Console'

/**
 * Renders the one page of the console. The build writes it to a file, and the
 * browser takes over from there.
 */
export function Document() {
  return (
    <html lang="en">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="robots" content="noindex" />
        <title>Identity</title>
      </head>
      <body>
        <Console />
      </body>
    </html>
  )
}
