import type { CaseDetail } from '../api/types.ts'
import type { Tone } from '../labels.ts'

type Summary = CaseDetail['analysis']['auth_summary'][number]

/** "pass" stays neutral: a header saying so is not proof. */
function tone(a: Summary): Tone {
  if (a.status === 'unknown') return 'none'
  if (a.status === 'conflicting') return 'warn'
  if (a.results.includes('fail')) return 'bad'
  if (a.results.includes('pass')) return 'info'
  return 'warn'
}

export default function AuthCards({ data }: { data: CaseDetail }) {
  const { auth_summary, auth_results } = data.analysis
  return (
    <dl className="grid gap-3 sm:grid-cols-3">
      {auth_summary.map((a) => {
        const reporters = [
          ...new Set(
            auth_results.filter((r) => r.method === a.method).map((r) => r.reported_by),
          ),
        ].filter(Boolean)
        return (
          <div key={a.method} className={`panel tone-${tone(a)} px-4 py-3`}>
            <dt className="flex items-center justify-between gap-2">
              <span className="font-semibold">{a.method.toUpperCase()}</span>
              <span className="badge">
                {a.status === 'unknown'
                  ? 'Unavailable'
                  : a.status === 'conflicting'
                    ? 'Conflicting reports'
                    : 'Reported by header'}
              </span>
            </dt>
            <dd className="text-tone mt-2 text-xl font-semibold">
              {a.status === 'unknown' ? 'Unknown' : a.results.join(', ')}
            </dd>
            <dd className="text-muted text-xs">
              {reporters.length ? (
                <>
                  Reported by <span className="evidence">{reporters.join(', ')}</span>
                </>
              ) : (
                'No header reports a result'
              )}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
