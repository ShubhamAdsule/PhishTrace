import { words } from '../labels.ts'
import { outcome, type Result } from '../outcome.ts'
import { Badge } from './ui.tsx'

export default function Reputation({ results }: { results: Result[] }) {
  if (results.length === 0) return <span className="text-muted text-xs whitespace-nowrap">Not looked up</span>
  return (
    <ul className="space-y-1.5">
      {results.map((r) => (
        <li key={r.provider}>
          <span className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium">{words(r.provider ?? '')}</span>
            <Badge tone={outcome(r).tone}>{outcome(r).label}</Badge>
          </span>
          <span className="text-muted text-xs">{r.summary}</span>
        </li>
      ))}
    </ul>
  )
}
