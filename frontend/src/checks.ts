import type { CaseDetail } from './api/types.ts'
import type { Tone } from './labels.ts'

export type CheckState = 'detected' | 'clear' | 'unavailable' | 'inconclusive' | 'not_applicable'

export const CHECK_STATES: Record<CheckState, { label: string; tone: Tone }> = {
  detected: { label: 'Detected', tone: 'bad' },
  clear: { label: 'Not detected', tone: 'info' },
  unavailable: { label: 'Unavailable', tone: 'none' },
  inconclusive: { label: 'Inconclusive', tone: 'warn' },
  not_applicable: { label: 'Not applicable', tone: 'none' },
}

export interface Check {
  name: string
  state: CheckState
  reason: string
}

/** Check name to the backend's coverage area. */
const AREAS: Record<string, string> = {
  Links: 'Links',
  'HTML body': 'HTML',
  Attachments: 'Attachments',
  'Threat intelligence': 'Threat intelligence',
}

/**
 * What each area of analysis can say, derived only from the stored analysis and findings.
 * "Not detected" is used only where there was something to check and it was parsed in full.
 */
export function checks(data: CaseDetail): Check[] {
  const { analysis, assessment, enrichments } = data
  const partial = analysis.parse_status === 'partial'

  const make = (name: string, category: string, missing: string | null, unsure?: string): Check => {
    const found = assessment.items.filter((i) => i.category === category).length
    if (found > 0) {
      const reason = `${String(found)} ${found === 1 ? 'finding' : 'findings'}`
      return { name, state: 'detected', reason }
    }
    if (partial) return { name, state: 'inconclusive', reason: 'Message only partly parsed' }
    if (assessment.coverage_areas.find((a) => a.name === AREAS[name])?.state === 'not_applicable') {
      return { name, state: 'not_applicable', reason: missing ?? 'Nothing to check' }
    }
    if (missing) return { name, state: 'unavailable', reason: missing }
    if (unsure) return { name, state: 'inconclusive', reason: unsure }
    return { name, state: 'clear', reason: 'No rule matched' }
  }

  const auth = analysis.auth_summary
  const unreported = auth.filter((a) => a.status !== 'reported').map((a) => a.method.toUpperCase())
  const incomplete = enrichments.filter((e) => e.status !== 'completed').length

  return [
    make('Sender identity', 'sender', analysis.metadata.sender ? null : 'No sender address'),
    make(
      'Authentication',
      'authentication',
      auth.every((a) => a.status === 'unknown') ? 'No results in headers' : null,
      unreported.length ? `${unreported.join(', ')} missing or conflicting` : undefined,
    ),
    make('Mail route', 'routing', analysis.hops.length ? null : 'No Received headers'),
    make('Links', 'url', analysis.urls.length ? null : 'No links to check'),
    make('HTML body', 'html', analysis.html_source ? null : 'No HTML body'),
    make('Attachments', 'attachment', analysis.attachments.length ? null : 'No attachments'),
    make(
      'Message wording',
      'content',
      analysis.body_text || analysis.html_source ? null : 'No body text',
    ),
    make(
      'Threat intelligence',
      'intel',
      enrichments.length ? null : 'No lookups run',
      incomplete ? `${String(incomplete)} lookup(s) gave no verdict` : undefined,
    ),
  ]
}
