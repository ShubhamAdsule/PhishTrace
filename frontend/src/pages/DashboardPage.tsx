import { useState } from 'react'
import { api } from '../api/client.ts'
import type { Priority, Stats, Verdict } from '../api/types.ts'
import CaseTable from '../components/CaseTable.tsx'
import { Distribution, Trend } from '../components/Charts.tsx'
import { Empty, ErrorNote, Loading, Panel } from '../components/ui.tsx'
import { useLoad } from '../hooks.ts'
import { PRIORITIES, VERDICTS, words } from '../labels.ts'

const RANGES: [string, number | null][] = [
  ['All time', null],
  ['Last 7 days', 7],
  ['Last 30 days', 30],
  ['Last 90 days', 90],
]

function since(days: number): string {
  return new Date(Date.now() - (days - 1) * 86_400_000).toISOString().slice(0, 10)
}

function Figures({ stats, range }: { stats: Stats; range: URLSearchParams }) {
  const open = Object.entries(stats.statuses)
    .filter(([s]) => s !== 'resolved' && s !== 'closed')
    .reduce((sum, [, n]) => sum + n, 0)
  const link = (extra: Record<string, string>) =>
    `#/search/${new URLSearchParams({ ...Object.fromEntries(range), ...extra }).toString()}`
  const figures = [
    ['Total investigations', stats.total, 'none', link({})],
    ['Open', open, 'info', link({ status: 'open' })],
    [
      'Likely phishing',
      stats.verdicts.likely_phishing ?? 0,
      'bad',
      link({ verdict: 'likely_phishing' }),
    ],
    ['Escalated', stats.statuses.escalated ?? 0, 'warn', link({ status: 'escalated' })],
    [
      'Pending review',
      stats.statuses.pending_review ?? 0,
      'warn',
      link({ status: 'pending_review' }),
    ],
  ] as const
  return (
    <ul className="grid grid-cols-2 gap-3 lg:grid-cols-5">
      {figures.map(([label, value, tone, href]) => (
        <li key={label}>
          <a
            href={href}
            className={`panel tone-${tone} hover:border-accent relative block h-full overflow-hidden px-4 py-3`}
          >
            <span aria-hidden="true" className="bg-tone absolute inset-y-0 left-0 w-0.5" />
            <span className="text-muted block text-xs">{label}</span>
            <span className="mt-1 block text-2xl font-semibold tabular-nums">{value}</span>
          </a>
        </li>
      ))}
    </ul>
  )
}

export default function DashboardPage() {
  const [days, setDays] = useState<number | null>(null)
  const range = new URLSearchParams()
  if (days) range.set('created_from', since(days))
  const found = useLoad(`stats?${range.toString()}`, () => api.stats(range))
  const stats = found.data

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <select
          className="field"
          aria-label="Date range"
          value={days ?? ''}
          onChange={(e) => {
            setDays(e.target.value ? Number(e.target.value) : null)
          }}
        >
          {RANGES.map(([label, value]) => (
            <option key={label} value={value ?? ''}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <ErrorNote message={found.error} onRetry={found.reload} />
      {found.loading && <Loading />}
      {stats && <Figures stats={stats} range={range} />}
      {stats?.total === 0 && (
        <Panel>
          <Empty title="No investigations in this range" icon="cases">
            <a className="link" href="#/new">
              Upload an email or open a synthetic sample
            </a>
          </Empty>
        </Panel>
      )}
      {stats && stats.total > 0 && (
        <>
          <div className="grid items-start gap-4 md:grid-cols-2 xl:grid-cols-3">
            <Panel title="Verdicts">
              <Distribution
                total={stats.total}
                rows={(Object.keys(VERDICTS) as Verdict[]).map((v) => ({
                  ...VERDICTS[v],
                  key: v,
                  count: stats.verdicts[v] ?? 0,
                  query: `verdict=${v}`,
                }))}
              />
            </Panel>
            <Panel title="Priorities">
              <Distribution
                total={stats.total}
                rows={(Object.keys(PRIORITIES) as Priority[]).reverse().map((p) => ({
                  key: p,
                  label: words(p),
                  tone: PRIORITIES[p],
                  count: stats.priorities[p] ?? 0,
                  query: `priority=${p}`,
                }))}
              />
            </Panel>
            <div className="space-y-4 md:col-span-2 xl:col-span-1">
              <Panel title="Cases added">
                <Trend days={stats.by_day} range={days} />
              </Panel>
              <Panel title="Repeated indicators">
                {stats.top_indicators.length === 0 ? (
                  <p className="text-muted">No indicator appears in more than one case.</p>
                ) : (
                  <ul className="space-y-2">
                    {stats.top_indicators.map((i) => (
                      <li key={`${i.type}:${i.value}`} className="flex items-start gap-3">
                        <span className="evidence min-w-0 flex-1">{i.value}</span>
                        <span className="text-muted text-xs whitespace-nowrap">{i.count} cases</span>
                      </li>
                    ))}
                  </ul>
                )}
                <a className="link mt-3 inline-block text-xs" href="#/iocs">
                  Open the IOC explorer
                </a>
              </Panel>
            </div>
          </div>
          <Panel
            title="Recent investigations"
            flush
            actions={
              <a className="link text-xs" href="#/cases">
                View all cases
              </a>
            }
          >
            <CaseTable cases={stats.recent} />
          </Panel>
        </>
      )}
    </div>
  )
}
