import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { fillDays } from './components/days.ts'
import Factors from './components/Factors.tsx'
import App from './App.tsx'
import { api } from './api/client.ts'
import type { GraphData } from './api/types.ts'
import { descendants, treeLayout, spanningTree } from './graphLayout.ts'
import { problemWith } from './intake.ts'
import { outcome } from './outcome.ts'
import CasesPage from './pages/CasesPage.tsx'
import { NEXT } from './workflow.ts'

vi.mock('./api/client.ts')
vi.mock('./api/health.ts', () => ({ checkHealth: () => new Promise(() => undefined) }))

afterEach(() => {
  cleanup()
  vi.resetAllMocks()
})

it('accepts only .eml and .msg files within the size limit', () => {
  expect(problemWith({ name: 'a.EML', size: 10 })).toBeNull()
  expect(problemWith({ name: 'a.msg', size: 10 })).toBeNull()
  expect(problemWith({ name: 'a.exe', size: 10 })).toMatch(/supported/)
  expect(problemWith({ name: 'a.eml', size: 0 })).toMatch(/empty/)
  expect(problemWith({ name: 'a.eml', size: 26 * 1024 * 1024 })).toMatch(/limit/)
})

it('never labels a missing answer as clean', () => {
  for (const status of ['unknown', 'failed', 'rate_limited', 'missing_credentials']) {
    expect(outcome({ status }).tone).not.toBe('ok')
  }
  expect(outcome({ status: 'completed', assessment: 'no_detections' }).tone).not.toBe('ok')
})

it('offers only transitions the workflow allows', () => {
  expect(NEXT.closed).toEqual(['reopened'])
  expect(NEXT.new).not.toContain('resolved')
})

const node = (id: string) => ({
  id,
  type: 'domain',
  label: id,
  kind: 'observed' as const,
  detail: [],
  case_id: null,
  ioc_id: null,
})
const graph: GraphData = {
  nodes: ['case', 'message', 'a', 'b', 'orphan'].map(node),
  edges: [
    { source: 'case', target: 'message', label: '', kind: 'observed' },
    { source: 'message', target: 'a', label: '', kind: 'observed' },
    { source: 'a', target: 'b', label: '', kind: 'observed' },
    { source: 'b', target: 'message', label: '', kind: 'observed' },
  ],
  truncated: false,
}

it('lays out every graph node once and collapses a branch', () => {
  const tree = spanningTree(graph)
  expect(treeLayout(tree, 'case', new Set()).size).toBe(5)
  const hidden = new Set(descendants(tree, 'message'))
  expect([...hidden].sort()).toEqual(['a', 'b'])
  expect(treeLayout(tree, 'case', hidden).size).toBe(3)
})

it('switches theme and remembers it', () => {
  vi.mocked(api.samples).mockReturnValue(new Promise(() => undefined))
  render(<App />)

  fireEvent.click(screen.getByRole('button', { name: 'Use light theme' }))

  expect(document.documentElement.dataset.theme).toBe('light')
  expect(window.localStorage.getItem('phishtrace.theme')).toBe('light')
})

it('asks the server to filter and paginate cases', async () => {
  vi.mocked(api.cases).mockResolvedValue({ items: [], total: 0, page: 1, page_size: 25 })
  render(<CasesPage initial="status=escalated" />)

  await act(() => Promise.resolve())

  const params = vi.mocked(api.cases).mock.calls.at(-1)?.[0]
  expect(params?.get('status')).toBe('escalated')
  expect(params?.get('page')).toBe('1')
  expect(screen.getByText('No case matches these filters')).toBeInTheDocument()
})

it('shows why the case list could not load', async () => {
  vi.mocked(api.cases).mockRejectedValue(new Error('The local API is not responding.'))
  render(<CasesPage initial="" />)

  await act(() => Promise.resolve())

  expect(screen.getByRole('alert')).toHaveTextContent('not responding')
})

it('includes days with no new case in the trend', () => {
  const days = fillDays([{ day: '2026-12-20', count: 2 }], null, Date.parse('2026-12-22T10:00:00Z'))

  expect(days).toHaveLength(14)
  expect(days.slice(-3).map((d) => d.count)).toEqual([2, 0, 0])
})

it('shows key findings, then collapsed categories, and explains suppressed points', () => {
  const item = {
    title: 'A finding',
    evidence: ['hxxp://example[.]test'],
    description: '',
    source: '',
    next_step: '',
    adjustment: '',
  }
  const assessment = {
    total: 20,
    items: [
      { ...item, rule_id: 'URL-002', category: 'url', severity: 'high', points: 20, rule_points: 20 },
      {
        ...item,
        rule_id: 'TXT-001',
        category: 'content',
        severity: 'low',
        points: 0,
        rule_points: 7,
        adjustment: 'Category limit reached',
      },
    ],
  } as unknown as Parameters<typeof Factors>[0]['assessment']
  render(<Factors assessment={assessment} />)

  fireEvent.click(screen.getByRole('button', { name: 'View all findings (2)' }))
  const url = screen.getByRole('button', { name: /Url/i })
  expect(url).toHaveAttribute('aria-expanded', 'false')
  expect(screen.getByRole('button', { name: /Content/ })).toHaveAttribute('aria-expanded', 'false')
  fireEvent.click(screen.getByRole('button', { name: 'Expand all' }))
  expect(screen.getByText('Not counted')).toBeVisible()
  expect(screen.getByText(/Nominal 7\. Category limit reached/)).toBeVisible()
  fireEvent.click(screen.getByRole('button', { name: 'Collapse all' }))
  expect(url).toHaveAttribute('aria-expanded', 'false')
})
