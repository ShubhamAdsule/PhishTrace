import type { Stats } from '../api/types.ts'
import type { Tone } from '../labels.ts'
import { fillDays } from './days.ts'

/** Counts as labelled bars. Each row links to the matching case list. */
export function Distribution({
  rows,
  total,
}: {
  rows: { key: string; label: string; tone: Tone; count: number; query: string }[]
  total: number
}) {
  return (
    <ul className="space-y-2">
      {rows.map((r) => (
        <li key={r.key} className={`tone-${r.tone}`}>
          <a href={`#/search/${r.query}`} className="hover:bg-raised block rounded">
            <span className="mb-1 flex justify-between gap-3">
              <span>{r.label}</span>
              <span className="tabular-nums">
                {r.count}
                <span className="text-muted ml-2 text-xs">
                  {total ? Math.round((r.count / total) * 100) : 0}%
                </span>
              </span>
            </span>
            <svg
              viewBox="0 0 100 4"
              preserveAspectRatio="none"
              className="h-1 w-full"
              aria-hidden="true"
            >
              <rect width="100" height="4" className="fill-line" />
              <rect width={total ? (r.count / total) * 100 : 0} height="4" className="fill-tone" />
            </svg>
          </a>
        </li>
      ))}
    </ul>
  )
}

export function Trend({ days, range }: { days: Stats['by_day']; range: number | null }) {
  const filled = fillDays(days, range)
  const peak = Math.max(...filled.map((d) => d.count), 1)
  return (
    <figure>
      <figcaption className="text-muted mb-2 text-xs">
        Per day (UTC), last {filled.length} days. Busiest day: {peak}.
      </figcaption>
      <ol className="border-line-strong flex h-20 items-end gap-px border-b">
        {filled.map((d) => (
          <li
            key={d.day}
            className="tone-info flex h-full min-w-0 flex-1 items-end"
            title={`${d.day}: ${String(d.count)}`}
          >
            <span className="sr-only">
              {d.day}: {d.count}
            </span>
            <svg
              viewBox="0 0 10 100"
              preserveAspectRatio="none"
              className="h-full w-full"
              aria-hidden="true"
            >
              <rect
                y={100 - (d.count / peak) * 100}
                width="10"
                height={(d.count / peak) * 100}
                className="fill-tone"
              />
            </svg>
          </li>
        ))}
      </ol>
      <div className="text-muted mt-1 flex justify-between text-xs">
        <span>{filled[0]?.day}</span>
        <span>{filled[filled.length - 1]?.day}</span>
      </div>
    </figure>
  )
}
