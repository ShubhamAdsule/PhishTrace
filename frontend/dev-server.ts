import type { ProxyOptions } from 'vite'

export const LOOPBACK_HOST = '127.0.0.1'

export function parsePort(name: string, value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback
  const port = Number(value)
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error(`${name} must be an integer between 1024 and 65535, got "${value}"`)
  }
  return port
}

/**
 * Forwards /api to the local backend. When the backend cannot be reached the
 * proxy answers 503 (Vite's default is 500), so the UI can tell "backend is
 * not running" apart from "backend returned an error".
 */
export function apiProxy(backendPort: number): ProxyOptions {
  return {
    target: `http://${LOOPBACK_HOST}:${String(backendPort)}`,
    configure(proxy) {
      proxy.on('error', (_error, _request, response) => {
        if (!('writeHead' in response)) return
        if (response.headersSent || response.writableEnded) return
        response.writeHead(503, { 'Content-Type': 'application/json' })
        response.end(JSON.stringify({ detail: 'Backend is not reachable' }))
      })
    },
  }
}

/**
 * No remote resources, no inline script, no framing. `dev` allows the nonce-tagged tags
 * Vite injects and its hot-reload socket.
 */
export function contentSecurityPolicy(dev?: { nonce: string; port: number }): string {
  const nonce = dev ? ` 'nonce-${dev.nonce}'` : ''
  const socket = dev ? ` ws://${LOOPBACK_HOST}:${String(dev.port)}` : ''
  return [
    "default-src 'none'",
    `script-src 'self'${nonce}`,
    `style-src 'self'${nonce}`,
    "img-src 'self' data:",
    `connect-src 'self'${socket}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join('; ')
}
