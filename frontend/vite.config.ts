import { randomBytes } from 'node:crypto'
import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { loadEnv } from 'vite'
import { defineConfig } from 'vitest/config'
import { apiProxy, contentSecurityPolicy, LOOPBACK_HOST, parsePort } from './dev-server.ts'

const repoRoot = path.resolve(import.meta.dirname, '..')

export default defineConfig(({ mode, command, isPreview }) => {
  // Read here only, in Node. The root .env is not Vite's envDir, so nothing in
  // it can end up in the browser bundle.
  const env = loadEnv(mode, repoRoot, 'PHISHTRACE_')
  const backendPort = parsePort('PHISHTRACE_BACKEND_PORT', env.PHISHTRACE_BACKEND_PORT, 8000)
  const frontendPort = parsePort('PHISHTRACE_FRONTEND_PORT', env.PHISHTRACE_FRONTEND_PORT, 5173)
  const proxy = { '/api': apiProxy(backendPort) }

  // Only the dev server needs a nonce, for the scripts and styles Vite injects.
  const nonce =
    command === 'serve' && !isPreview ? randomBytes(16).toString('base64') : undefined
  const headers = (dev?: { nonce: string; port: number }) => ({
    'Content-Security-Policy': contentSecurityPolicy(dev),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  })

  return {
    ...(nonce ? { html: { cspNonce: nonce } } : {}),
    plugins: [react(), tailwindcss()],
    server: {
      host: LOOPBACK_HOST,
      port: frontendPort,
      strictPort: true,
      proxy,
      headers: headers(nonce ? { nonce, port: frontendPort } : undefined),
    },
    preview: {
      host: LOOPBACK_HOST,
      port: frontendPort,
      strictPort: true,
      proxy,
      headers: headers(),
    },
    test: {
      environment: 'jsdom',
      setupFiles: './src/test-setup.ts',
      restoreMocks: true,
      unstubGlobals: true,
    },
  }
})
