import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { checkHealth } from './api/health.ts'
import BackendStatus from './components/BackendStatus.tsx'

vi.mock('./api/health.ts')

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

it('shows a checking state before the first result', () => {
  vi.mocked(checkHealth).mockReturnValue(new Promise(() => undefined))
  render(<BackendStatus />)

  expect(screen.getByRole('status')).toHaveTextContent('Checking')
})

it('recovers from unavailable to connected without a page reload', async () => {
  vi.mocked(checkHealth)
    .mockResolvedValueOnce({ state: 'unavailable' })
    .mockResolvedValue({ state: 'connected', version: '3.0.1' })
  render(<BackendStatus />)

  await act(() => vi.advanceTimersByTimeAsync(0))
  expect(screen.getByRole('status')).toHaveTextContent('Unavailable')

  await act(() => vi.advanceTimersByTimeAsync(10_000))
  expect(screen.getByRole('status')).toHaveTextContent('ConnectedAPI version 3.0.1')
})

it('shows why a health check failed', async () => {
  vi.mocked(checkHealth).mockResolvedValue({ state: 'failed', reason: 'HTTP 500' })
  render(<BackendStatus />)

  await act(() => vi.advanceTimersByTimeAsync(0))
  expect(screen.getByRole('status')).toHaveTextContent('Failed')
  expect(screen.getByRole('status')).toHaveTextContent('HTTP 500')
})
