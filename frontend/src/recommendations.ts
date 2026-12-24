import type { CaseDetail, Verdict } from './api/types.ts'

const ADVICE: Record<Verdict, string[]> = {
  likely_phishing: [
    'Do not click links, open attachments or reply.',
    'Escalate, and check whether anyone else received it or acted on it.',
  ],
  suspicious: [
    'Do not click links or open attachments until it is verified.',
    'Confirm the request with the sender through contact details you already hold.',
  ],
  low_risk: ['If it asks for money, credentials or data, verify through a known contact first.'],
  no_strong_indicators: [
    'If it asks for money, credentials or data, verify through a known contact first.',
  ],
  inconclusive: [
    'Review it by hand. If it was pasted or converted, analyze the original .eml file.',
  ],
  benign: ['Keep the analyst note with the case so the decision can be reviewed.'],
}

export function recommendations(data: CaseDetail): string[] {
  const strongest = [...data.assessment.items].sort((a, b) => b.points - a.points)
  const steps = data.verdict === 'benign' ? [] : strongest.map((i) => i.next_step).filter(Boolean)
  return [...new Set([...ADVICE[data.verdict], ...steps])].slice(0, 5)
}
