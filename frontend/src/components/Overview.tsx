import type { CaseDetail } from '../api/types.ts'
import { CHECK_STATES, checks, type CheckState } from '../checks.ts'
import { analysisCounts, enrichmentText } from '../coverage.ts'
import Factors from './Factors.tsx'
import Icon, { type IconName } from './Icon.tsx'
import { Panel } from './ui.tsx'

const ICONS: Record<CheckState, IconName> = {
  detected: 'alert',
  clear: 'minus',
  unavailable: 'help',
  inconclusive: 'help',
  not_applicable: 'minus',
}

/** Check name to the coverage area that describes it. */
const AREAS: Record<string, string> = {
  'Sender identity': 'Sender',
  Authentication: 'Authentication',
  'Mail route': 'Routing',
  Links: 'Links',
  'HTML body': 'HTML',
  Attachments: 'Attachments',
  'Message wording': 'Wording',
  'Threat intelligence': 'Threat intelligence',
}

function Card({
  title,
  percent,
  counts,
  children,
}: {
  title: string
  percent: number | null
  counts: string
  children: React.ReactNode
}) {
  return (
    <section className="panel px-4 py-3" aria-label={title}>
      <h2 className="text-base">{title}</h2>
      <p className="mt-1 flex items-baseline gap-2">
        <span className="text-2xl font-semibold tabular-nums">
          {percent === null ? 'N/A' : `${String(percent)}%`}
        </span>
        <span className="text-muted">{counts}</span>
      </p>
      <progress
        className="meter mt-1 block h-2 w-full"
        max={100}
        value={percent ?? 0}
        aria-label={`${title}: ${percent === null ? 'not applicable' : `${String(percent)}%`}`}
      />
      <details className="mt-2">
        <summary className="text-muted">Breakdown</summary>
        <div className="mt-2">{children}</div>
      </details>
    </section>
  )
}

function Checks({ data }: { data: CaseDetail }) {
  const { assessment, analysis } = data
  return (
    <>
      <ul className="divide-line divide-y">
        {checks(data).map((c) => {
          const area = assessment.coverage_areas.find((a) => a.name === AREAS[c.name])
          return (
            <li key={c.name} className={`tone-${CHECK_STATES[c.state].tone} flex gap-3 py-2`}>
              <Icon name={ICONS[c.state]} className="text-tone mt-0.5 size-4" />
              <div className="min-w-0 flex-1">
                <p className="font-medium">{c.name}</p>
                <p className="text-muted text-xs">
                  {c.reason}
                  {area?.state === 'missing' &&
                    area.name !== 'Threat intelligence' &&
                    '. Lowers coverage'}
                </p>
              </div>
              <span className="badge self-start">{CHECK_STATES[c.state].label}</span>
            </li>
          )
        })}
      </ul>
      <p className="text-muted mt-2">
        {assessment.confidence_reasons.join('. ')}
        {assessment.confidence_reasons.length > 0 && '.'} Authentication results come from headers
        and were not verified.
      </p>
      <p className="mt-2 font-medium">What this does not tell you</p>
      <ul className="text-muted list-disc space-y-1.5 pl-4">
        {[...assessment.gaps, ...analysis.warnings].map((g) => (
          <li key={g}>{g}</li>
        ))}
      </ul>
      <p className="text-muted mt-2 text-xs">Scoring rules {assessment.rule_version}</p>
    </>
  )
}

function Lookups({ data }: { data: CaseDetail }) {
  const c = data.enrichment_coverage
  const rows: [string, number][] = [
    ['Completed, including Not found', c.completed],
    ['Failed or rate limited', c.failed],
    ['Unavailable or no key', c.unavailable],
    ['Pending, not looked up', c.pending],
  ]
  return (
    <>
      <dl className="space-y-1">
        {rows.map(([label, count]) => (
          <div key={label} className="flex justify-between gap-3">
            <dt className="text-muted">{label}</dt>
            <dd className="tabular-nums">{count}</dd>
          </div>
        ))}
      </dl>
      <p className="text-muted mt-2">
        Distinct public indicators of a supported type with at least one completed lookup. Lookups
        run only when you start them. Not found does not mean safe.
      </p>
    </>
  )
}

export default function Overview({ data }: { data: CaseDetail }) {
  const { assessment } = data
  const actions = [...new Set(assessment.items.map((i) => i.next_step).filter(Boolean))].slice(0, 3)
  return (
    <div className="space-y-4">
      <div className="grid items-start gap-4 sm:grid-cols-2">
        <Card
          title="Analysis coverage"
          percent={assessment.coverage}
          counts={analysisCounts(data) || 'Not measured'}
        >
          <Checks data={data} />
        </Card>
        <Card
          title="IOC enrichment coverage"
          percent={data.enrichment_coverage.percent}
          counts={enrichmentText(data)}
        >
          <Lookups data={data} />
        </Card>
      </div>
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_19rem]">
        <div className="min-w-0">
          <Factors assessment={assessment} />
        </div>
        <Panel title="Recommended next actions">
          {actions.length === 0 ? (
            <p className="text-muted">
              No rule matched. Confirm the sender through a known contact before closing.
            </p>
          ) : (
            <ol className="list-decimal space-y-2 pl-5">
              {actions.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ol>
          )}
        </Panel>
      </div>
    </div>
  )
}
