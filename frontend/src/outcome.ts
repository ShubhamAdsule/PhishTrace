import { words, type Tone } from './labels.ts'

export type Result = Partial<Record<'provider' | 'status' | 'assessment' | 'summary', string | null>>

/** A completed lookup with no detections is not a clean bill, so it stays neutral. */
export function outcome(r: Result): { label: string; tone: Tone } {
  if (r.status !== 'completed') {
    const warn = r.status === 'failed' || r.status === 'rate_limited'
    const label = r.status === 'unknown' ? 'Not found' : words(r.status ?? 'unknown')
    return { label, tone: warn ? 'warn' : 'none' }
  }
  if (r.assessment === 'malicious') return { label: 'Malicious', tone: 'bad' }
  if (r.assessment === 'suspicious') return { label: 'Suspicious', tone: 'warn' }
  if (r.assessment === 'not_listed') return { label: 'Not found', tone: 'info' }
  return { label: words(r.assessment ?? 'unknown'), tone: 'info' }
}
