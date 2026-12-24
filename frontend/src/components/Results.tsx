import type { CaseDetail, Verdict } from '../api/types.ts'
import { CHECK_STATES, checks } from '../checks.ts'
import { analysisCounts, enrichmentText } from '../coverage.ts'
import { VERDICTS, words } from '../labels.ts'
import Factors from './Factors.tsx'
import { recommendations } from '../recommendations.ts'
import { Panel } from './ui.tsx'

// Mirrors SUSPICIOUS and LIKELY_PHISHING in backend/phishtrace/scoring.py.
const THRESHOLDS = [
  { at: 35, label: 'Suspicious' },
  { at: 65, label: 'Likely phishing' },
]

const MEANING: Record<Verdict, string> = {
  likely_phishing: 'Several strong signs of phishing were found. Treat this email as hostile.',
  suspicious: 'Some signs of phishing were found. Verify before anyone acts on this email.',
  low_risk: 'Only weak signs were found. This does not show that the email is safe.',
  no_strong_indicators:
    'No strong signs were found. This does not mean the email is safe; phishing can pass these rules.',
  inconclusive:
    'Too little could be checked to judge this email. Do not treat it as safe on this result.',
  benign: 'An analyst marked this email benign. The score below is still what the rules found.',
}

function byCategory(data: CaseDetail) {
  const totals = new Map<string, { points: number; findings: number }>()
  for (const item of data.assessment.items) {
    const row = totals.get(item.category) ?? { points: 0, findings: 0 }
    totals.set(item.category, {
      points: row.points + item.points,
      findings: row.findings + 1,
    })
  }
  return [...totals].sort((a, b) => b[1].points - a[1].points)
}

function CategoryChart({ data }: { data: CaseDetail }) {
  const rows = byCategory(data)
  const largest = Math.max(1, ...rows.map(([, r]) => r.points))
  if (rows.length === 0) return <p className="text-muted">No scoring rule matched.</p>
  const sum = rows.reduce((total, [, r]) => total + r.points, 0)
  return (
    <>
      <ul className="space-y-2.5" aria-label="Points by category">
        {rows.map(([category, row]) => (
          <li key={category} className={`cat-${category}`}>
            <p className="flex justify-between gap-3">
              <span>{words(category)}</span>
              <span className="text-muted tabular-nums">
                {row.points} {row.points === 1 ? 'point' : 'points'}, {row.findings}{' '}
                {row.findings === 1 ? 'finding' : 'findings'}
              </span>
            </p>
            <svg viewBox="0 0 100 4" preserveAspectRatio="none" className="h-2 w-full" aria-hidden>
              <rect width="100" height="4" className="fill-line" />
              <rect width={(row.points / largest) * 100} height="4" className="cat-fill" />
            </svg>
          </li>
        ))}
      </ul>
      {sum > 100 && (
        <p className="text-muted mt-3 text-xs">
          These add up to {sum} points. The risk score is capped at 100.
        </p>
      )}
    </>
  )
}

export default function Results({ data, onLookups }: { data: CaseDetail; onLookups: () => void }) {
  const { assessment } = data
  const verdict = VERDICTS[data.verdict]
  return (
    <div className="space-y-4">
      <section className={`panel tone-${verdict.tone}`} aria-label="Verdict">
        <div className="panel-body grid gap-6 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <div>
            <p className="text-muted text-xs">Verdict{data.overridden && ', set by analyst'}</p>
            <p className="text-tone text-3xl font-semibold">{verdict.label}</p>
            <p className="mt-2">{MEANING[data.verdict]}</p>
            {data.override && (
              <p className="text-muted mt-2 [overflow-wrap:anywhere]">
                {data.override.analyst}: {data.override.reason}
              </p>
            )}
          </div>
          <div>
            <p className="text-muted text-xs">Risk score</p>
            <p className="mb-2">
              <span className="text-3xl font-semibold tabular-nums">{assessment.total}</span>
              <span className="text-muted"> of 100 points</span>
            </p>
            <div className="relative">
              <svg
                viewBox="0 0 100 4"
                preserveAspectRatio="none"
                className="h-2.5 w-full rounded-sm"
                role="img"
                aria-label={`Risk score ${String(assessment.total)} of 100 points`}
              >
                <rect width="100" height="4" className="fill-line" />
                <rect
                  width={assessment.total}
                  height="4"
                  fill="currentColor"
                  className="text-tone"
                />
              </svg>
              {THRESHOLDS.map((t) => (
                <span
                  key={t.at}
                  aria-hidden
                  className="bg-ink absolute -top-1 h-4.5 w-px"
                  style={{ left: `${String(t.at)}%` }}
                />
              ))}
            </div>
            <p className="text-muted mt-2 text-xs">
              {THRESHOLDS.map((t) => `${t.label} from ${String(t.at)}`).join('. ')}. Points come
              from matched rules. The score is not a probability.
            </p>
            <p className="mt-2 text-xs">
              Evidence confidence: {words(assessment.confidence)}. Analysis coverage:{' '}
              {assessment.coverage === null
                ? 'not measured'
                : `${String(assessment.coverage)}% (${analysisCounts(data)})`}
              .
            </p>
          </div>
        </div>
      </section>

      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Panel title="Where the points came from">
          <CategoryChart data={data} />
        </Panel>
        <Panel title="What was checked">
          <ul className="divide-line divide-y">
            {checks(data).map((c) => (
              <li
                key={c.name}
                className={`tone-${CHECK_STATES[c.state].tone} flex items-center gap-3 py-1.5`}
              >
                <span className="min-w-0 flex-1">
                  {c.name}
                  <span className="text-muted block text-xs">{c.reason}</span>
                </span>
                <span className="badge">{CHECK_STATES[c.state].label}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel title="Recommendations">
        <ul className="list-disc space-y-1.5 pl-5">
          {recommendations(data).map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      </Panel>

      <Factors assessment={assessment} />

      <Panel title="Threat intelligence">
        <p>{enrichmentText(data)}</p>
        <p className="text-muted mt-1 mb-3 text-xs">
          Nothing is sent to a provider unless you start a lookup. Not found does not mean safe.
        </p>
        <button type="button" className="btn" onClick={onLookups}>
          Choose indicators to look up
        </button>
      </Panel>

      <details className="panel">
        <summary className="cursor-pointer px-4 py-3">Limits of this result</summary>
        <ul className="text-muted list-disc space-y-1.5 px-4 pb-4 pl-9">
          {[...assessment.gaps, ...data.analysis.warnings].map((g) => (
            <li key={g}>{g}</li>
          ))}
          <li>Detection is rule based. It can miss phishing and can flag legitimate email.</li>
        </ul>
      </details>
    </div>
  )
}
