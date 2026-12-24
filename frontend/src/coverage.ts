import type { CaseDetail } from './api/types.ts'

/** "7 of 8 categories", matching the percentage the backend reports. */
export function analysisCounts({ assessment }: CaseDetail): string {
  const areas = assessment.coverage_areas.filter(
    (a) => a.name !== 'Threat intelligence' && a.state !== 'not_applicable',
  )
  const done = areas.filter((a) => a.state === 'assessed').length
  return areas.length ? `${String(done)} of ${String(areas.length)} categories` : ''
}

export function enrichmentText({ enrichment_coverage: c }: CaseDetail): string {
  return c.eligible
    ? `${String(c.completed)} of ${String(c.eligible)} indicators`
    : 'No eligible indicators'
}
