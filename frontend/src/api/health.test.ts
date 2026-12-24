import { describe, expect, it, vi } from 'vitest'
import { checkHealth } from './health.ts'

const healthy = { status: 'ok', service: 'phishtrace-backend', version: '3.0.1' }

function stubResponse(body: string, status = 200) {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { status })))
}

describe('checkHealth', () => {
  it('reports connected for a valid health response', async () => {
    stubResponse(JSON.stringify(healthy))
    expect(await checkHealth()).toEqual({ state: 'connected', version: '3.0.1' })
  })

  it('reports unavailable when the request cannot complete', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')))
    expect(await checkHealth()).toEqual({ state: 'unavailable' })
  })

  it('reports unavailable when the dev proxy cannot reach the backend', async () => {
    stubResponse('{}', 503)
    expect(await checkHealth()).toEqual({ state: 'unavailable' })
  })

  it('reports failed, not unavailable, when the backend returns an error', async () => {
    stubResponse('{}', 500)
    expect(await checkHealth()).toEqual({ state: 'failed', reason: 'HTTP 500' })
  })

  it.each([
    ['not JSON', '<html></html>'],
    ['another service', JSON.stringify({ ...healthy, service: 'other' })],
    ['a missing version', JSON.stringify({ status: 'ok', service: 'phishtrace-backend' })],
  ])('reports failed for %s', async (_case, body) => {
    stubResponse(body)
    expect(await checkHealth()).toEqual({
      state: 'failed',
      reason: 'Unexpected response format',
    })
  })
})
