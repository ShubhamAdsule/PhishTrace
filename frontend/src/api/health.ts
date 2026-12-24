/**
 * Outcome of a backend health check.
 * - connected:   the backend answered with a valid health response
 * - unavailable: no answer (not running, unreachable, or timed out)
 * - failed:      something answered, but not with a valid health response
 */
export type HealthResult =
  | { state: 'connected'; version: string }
  | { state: 'unavailable' }
  | { state: 'failed'; reason: string }

const TIMEOUT_MS = 5_000
const GATEWAY_STATUSES = new Set([502, 503, 504])

function parseVersion(body: unknown): string | null {
  if (typeof body !== 'object' || body === null) return null
  if (!('status' in body) || body.status !== 'ok') return null
  if (!('service' in body) || body.service !== 'phishtrace-backend') return null
  if (!('version' in body) || typeof body.version !== 'string') return null
  return body.version
}

export async function checkHealth(): Promise<HealthResult> {
  let response: Response
  try {
    response = await fetch('/api/health', { signal: AbortSignal.timeout(TIMEOUT_MS) })
  } catch {
    return { state: 'unavailable' }
  }

  if (GATEWAY_STATUSES.has(response.status)) return { state: 'unavailable' }
  if (!response.ok) return { state: 'failed', reason: `HTTP ${String(response.status)}` }

  const body: unknown = await response.json().catch(() => null)
  const version = parseVersion(body)
  return version === null
    ? { state: 'failed', reason: 'Unexpected response format' }
    : { state: 'connected', version }
}
