import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import type { CaseDetail } from './api/types.ts'
import Results from './components/Results.tsx'
import { recommendations } from './recommendations.ts'

afterEach(cleanup)

const item = {
  title: 'A finding',
  evidence: [],
  description: '',
  source: '',
  adjustment: '',
  severity: 'high',
}

function made(verdict: CaseDetail['verdict'], items: object[], total: number): CaseDetail {
  return {
    verdict,
    overridden: false,
    override: null,
    enrichments: [],
    enrichment_coverage: {
      percent: null,
      eligible: 0,
      completed: 0,
      failed: 0,
      unavailable: 0,
      pending: 0,
    },
    analysis: {
      parse_status: 'completed',
      warnings: [],
      auth_summary: [],
      hops: [],
      urls: [],
      attachments: [],
      html_source: '',
      body_text: 'x',
      metadata: { sender: null },
    },
    assessment: {
      total,
      items,
      confidence: 'low',
      coverage: null,
      coverage_areas: [],
      gaps: [],
    },
  } as unknown as CaseDetail
}

const url = {
  ...item,
  rule_id: 'URL-002',
  category: 'url',
  points: 20,
  rule_points: 20,
}
const sender = {
  ...item,
  rule_id: 'SND-001',
  category: 'sender',
  points: 15,
  rule_points: 15,
}

it('never presents a quiet result as safe', () => {
  render(<Results data={made('no_strong_indicators', [], 0)} onLookups={vi.fn()} />)

  expect(screen.getByText(/This does not mean the email is safe/)).toBeInTheDocument()
  expect(screen.getByText(/The score is not a probability/)).toBeInTheDocument()
  expect(screen.getByText('No scoring rule matched.')).toBeInTheDocument()
})

it('charts the points of the actual findings and offers lookups', () => {
  const onLookups = vi.fn()
  const data = made(
    'suspicious',
    [
      { ...url, next_step: 'Check the link' },
      { ...sender, next_step: '' },
    ],
    35,
  )
  render(<Results data={data} onLookups={onLookups} />)

  const chart = screen.getByRole('list', { name: 'Points by category' })
  expect(chart).toHaveTextContent('URL20 points, 1 finding')
  expect(chart).toHaveTextContent('Sender15 points, 1 finding')
  expect(recommendations(data)).toContain('Check the link')
  fireEvent.click(screen.getByRole('button', { name: 'Choose indicators to look up' }))
  expect(onLookups).toHaveBeenCalled()
})

it('keeps the score bar on a 0 to 100 scale and says when points are capped', () => {
  const big = { ...url, points: 90, next_step: '' }
  render(
    <Results
      data={made('likely_phishing', [big, { ...sender, next_step: '' }], 100)}
      onLookups={vi.fn()}
    />,
  )

  const bar = screen.getByRole('img', { name: 'Risk score 100 of 100 points' })
  expect(bar.querySelectorAll('rect')[1]).toHaveAttribute('width', '100')
  expect(screen.getByText(/add up to 105 points/)).toBeInTheDocument()
})
