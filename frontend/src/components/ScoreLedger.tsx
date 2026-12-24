import type { CaseDetail } from '../api/types.ts'

/** The score as a bar made of the findings that produced it. */
export function LedgerBar({ assessment }: { assessment: CaseDetail['assessment'] }) {
  const counted = assessment.items.filter((i) => i.points > 0)
  const sum = counted.reduce((total, i) => total + i.points, 0)
  const scale = Math.max(100, sum)
  return (
    <svg
      viewBox={`0 0 ${String(scale)} 4`}
      preserveAspectRatio="none"
      className="h-2.5 w-full rounded-sm"
      role="img"
      aria-label={`Score ${String(assessment.total)} of 100, from ${String(counted.length)} findings`}
    >
      <rect width={scale} height="4" className="fill-line" />
      {counted.map((item, index) => (
        <rect
          key={item.rule_id}
          className={`cat-${item.category} cat-fill`}
          x={counted.slice(0, index).reduce((total, i) => total + i.points, 0)}
          width={Math.max(item.points - 0.6, 0.4)}
          height="4"
        >
          <title>{`${item.title}: ${String(item.points)} points`}</title>
        </rect>
      ))}
    </svg>
  )
}

