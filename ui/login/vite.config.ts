import { fileURLToPath, URL } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const source = fileURLToPath(new URL('./src', import.meta.url))

/**
 * Writes one script and one stylesheet into the server. They are committed, so
 * that `cargo build` never needs Node, and CI fails when they differ from
 * their source.
 */
export default defineConfig({
  resolve: {
    alias: [{ find: /^login:(.*)/, replacement: `${source}/$1` }],
  },
  plugins: [react({ compiler: { reportDiagnostics: true } })],
  build: {
    outDir: fileURLToPath(new URL('../../crates/identity/assets', import.meta.url)),
    emptyOutDir: false,
    cssTarget: 'esnext',
    cssCodeSplit: false,
    rollupOptions: {
      input: 'src/main.tsx',
      output: {
        format: 'iife',
        entryFileNames: 'login.js',
        assetFileNames: 'login[extname]',
      },
    },
  },
})
