import { downloadReport } from '../download.ts'
import type { CaseSummary } from '../api/types.ts'
import { useAction } from '../hooks.ts'
import { when } from '../labels.ts'
import Icon from './Icon.tsx'
import { ErrorNote, PriorityBadge, Score, StatusBadge, Table, VerdictBadge } from './ui.tsx'

export default function CaseTable({ cases }: { cases: CaseSummary[] }) {
  const { busy, error, run } = useAction()
  const head = [
    'Case',
    'Subject and sender',
    'Priority',
    'Verdict',
    'Risk score',
    'Status',
    'Date',
    <span className="sr-only">Actions</span>,
  ]
  return (
    <>
      <ErrorNote message={error} />
      <Table head={head}>
        {cases.map((c) => (
          <tr key={c.id} className="hover:bg-raised/60 transition-colors">
            <td data-label="Case" className="text-muted tabular-nums">
              <span>#{c.id}</span>
            </td>
            <td data-label="Subject" className="max-w-96 min-w-32">
              <div>
                <a
                  className="font-medium [overflow-wrap:anywhere] hover:underline"
                  href={`#/cases/${String(c.id)}`}
                >
                  {c.title}
                </a>
                <p className="evidence text-muted">{c.sender || 'No sender'}</p>
                <p className="text-muted text-xs">
                  {[c.assignee && `Assigned to ${c.assignee}`, c.tags.join(', ')]
                    .filter(Boolean)
                    .join('. ')}
                </p>
              </div>
            </td>
            <td data-label="Priority">
              <PriorityBadge priority={c.priority} />
            </td>
            <td data-label="Verdict">
              <VerdictBadge verdict={c.verdict} overridden={c.overridden} />
            </td>
            <td data-label="Risk score">
              <Score value={c.score} verdict={c.verdict} />
            </td>
            <td data-label="Status">
              <StatusBadge status={c.status} />
            </td>
            <td data-label="Date" className="text-muted text-xs whitespace-nowrap">
              <span title={when(c.created_at)}>
                {new Date(c.created_at).toLocaleDateString(undefined, {
                  day: 'numeric',
                  month: 'short',
                  year: '2-digit',
                })}
              </span>
            </td>
            <td data-label="Actions">
              <div className="flex gap-1">
                <a
                  className="btn px-2"
                  href={`#/cases/${String(c.id)}`}
                  aria-label={`Open case ${String(c.id)}`}
                >
                  Open
                </a>
                <button
                  type="button"
                  className="btn btn-quiet px-1.5"
                  disabled={busy}
                  aria-label={`Download PDF report for case ${String(c.id)}`}
                  title="Download PDF report"
                  onClick={() => void run(() => downloadReport(c.id, 'pdf'))}
                >
                  <Icon name="download" />
                </button>
              </div>
            </td>
          </tr>
        ))}
      </Table>
    </>
  )
}
