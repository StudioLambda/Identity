import { writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL, URL } from 'node:url'
import react from '@vitejs/plugin-react'
import rsc from '@vitejs/plugin-rsc'
import { type Plugin } from 'vite'
import { defineConfig } from 'vitest/config'

const source = fileURLToPath(new URL('./src', import.meta.url))

/**
 * Where a running Identity listens. Its issuer has to be the address of the
 * dev server, `http://localhost:5173`, so that both have one origin.
 */
const identity = process.env.IDENTITY_URL ?? 'http://localhost:8080'

/**
 * Writes the HTML and the payload of the console once all environments
 * are built, so that any static host can serve it.
 */
function prerender(): Plugin {
  return {
    name: 'console:prerender',
    buildApp: {
      order: 'post',
      async handler({ environments }) {
        const { client, rsc } = environments
        const entry = resolve(rsc.config.root, rsc.config.build.outDir, 'index.js')
        const output = resolve(client.config.root, client.config.build.outDir)
        const { renderFiles }: typeof import('./src/entries/server') = await import(
          pathToFileURL(entry).href
        )

        for (const { path, body } of await renderFiles()) {
          await writeFile(join(output, path), body)
        }
      },
    },
  }
}

export default defineConfig(({ command }) => ({
  // Relative in the build, so that the console works in any folder of a host.
  base: command === 'serve' ? '/console/' : './',
  resolve: {
    alias: [{ find: /^console:(.*)/, replacement: `${source}/$1` }],
  },
  plugins: [
    // The tests render client components alone, in one environment.
    process.env.VITEST === undefined && [
      rsc({
        entries: {
          rsc: './src/entries/server.tsx',
          ssr: './src/entries/html.tsx',
          client: './src/entries/browser.tsx',
        },
      }),
      prerender(),
    ],
    react({ compiler: { reportDiagnostics: true } }),
  ],
  server: {
    proxy: Object.fromEntries(
      ['/.well-known', '/api', '/assets', '/consent', '/link', '/login', '/oauth'].map((path) => [
        path,
        identity,
      ])
    ),
  },
  build: {
    cssTarget: 'esnext',
  },
  test: {
    environment: 'happy-dom',
    setupFiles: './setupTests.ts',
  },
}))
