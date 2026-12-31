import { fileURLToPath, URL } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const source = fileURLToPath(new URL('./src', import.meta.url))

/**
 * Writes one script and one stylesheet into `dist`, under fixed names. The
 * server puts both in its binary, so this build comes before `cargo build`.
 */
export default defineConfig({
  resolve: {
    alias: [{ find: /^login:(.*)/, replacement: `${source}/$1` }],
  },
  plugins: [react({ compiler: { reportDiagnostics: true } })],
  build: {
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
