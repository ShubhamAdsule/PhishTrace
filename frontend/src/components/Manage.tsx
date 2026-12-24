import { useState } from 'react'
import { api, type CaseChange } from '../api/client.ts'
import type { CaseDetail } from '../api/types.ts'
import { downloadReport } from '../download.ts'
import { useAction } from '../hooks.ts'
import { CATEGORIES, VERDICTS, when, words } from '../labels.ts'
import { NEXT } from '../workflow.ts'
import ConfirmDialog from './ConfirmDialog.tsx'
import { Empty, ErrorNote, Panel, Table } from './ui.tsx'

interface Props {
  data: CaseDetail
  onChange: (value: CaseDetail) => void
}

export default function Manage({ data, onChange }: Props) {
  const [note, setNote] = useState('')
  const [tags, setTags] = useState(data.tags.join(', '))
  const [assignee, setAssignee] = useState(data.assignee)
  const [verdict, setVerdict] = useState<string>(data.override?.verdict ?? '')
  const [reason, setReason] = useState('')
  const [deleteReason, setDeleteReason] = useState('')
  const [asking, setAsking] = useState<'delete' | 'reassess' | null>(null)
  const { busy, error, run } = useAction()
  const apply = (request: () => Promise<CaseDetail>, after?: () => void) =>
    void run(async () => {
      onChange(await request())
      after?.()
    })
  const change = (value: CaseChange) => {
    apply(() => api.update(data.id, value))
  }

  return (
    <div className="grid items-start gap-4 xl:grid-cols-[22rem_minmax(0,1fr)]">
      <div className="min-w-0 space-y-4">
        <ErrorNote message={error} />
        <Panel title="Workflow">
          <div className="space-y-3">
            <label className="text-muted block text-xs">
              Status
              <select
                className="field mt-1 block w-full"
                aria-label="Status"
                value={data.status}
                disabled={busy}
                onChange={(e) => {
                  change({ status: e.target.value })
                }}
              >
                {[data.status, ...NEXT[data.status]].map((s) => (
                  <option key={s} value={s}>
                    {words(s)}
                  </option>
                ))}
              </select>
            </label>
            <label className="text-muted block text-xs">
              Priority
              <select
                className="field mt-1 block w-full"
                aria-label="Priority"
                value={data.priority}
                disabled={busy}
                onChange={(e) => {
                  change({ priority: e.target.value })
                }}
              >
                {['low', 'medium', 'high', 'critical'].map((p) => (
                  <option key={p} value={p}>
                    {words(p)}
                  </option>
                ))}
              </select>
            </label>
            <label className="text-muted block text-xs">
              Category
              <select
                className="field mt-1 block w-full"
                aria-label="Category"
                value={data.category}
                disabled={busy}
                onChange={(e) => {
                  change({ category: e.target.value })
                }}
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {words(c)}
                  </option>
                ))}
              </select>
            </label>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                change({ assignee })
              }}
            >
              <input
                className="field min-w-0 flex-1"
                aria-label="Assigned to"
                placeholder="Assigned to"
                maxLength={80}
                value={assignee}
                onChange={(e) => {
                  setAssignee(e.target.value)
                }}
              />
              <button className="btn" disabled={busy || assignee === data.assignee}>
                Assign
              </button>
            </form>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                change({ tags: tags.split(',') })
              }}
            >
              <input
                className="field min-w-0 flex-1"
                aria-label="Tags, separated by commas"
                placeholder="Tags, comma separated"
                value={tags}
                onChange={(e) => {
                  setTags(e.target.value)
                }}
              />
              <button className="btn" disabled={busy}>
                Save tags
              </button>
            </form>
          </div>
        </Panel>
        <Panel title="Verdict override">
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              apply(
                () => api.override(data.id, verdict || null, reason),
                () => {
                  setReason('')
                },
              )
            }}
          >
            <select
              className="field w-full"
              aria-label="Analyst verdict"
              value={verdict}
              onChange={(e) => {
                setVerdict(e.target.value)
              }}
            >
              <option value="">Use the calculated verdict</option>
              {Object.entries(VERDICTS).map(([value, { label }]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <input
              className="field w-full"
              aria-label="Reason"
              placeholder="Justification, at least 5 characters"
              maxLength={1000}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value)
              }}
            />
            <button
              className="btn"
              disabled={busy || reason.trim().length < 5 || (!verdict && !data.override)}
            >
              Save decision
            </button>
            <p className="text-muted text-xs">The calculated score stays visible.</p>
          </form>
        </Panel>
        <Panel title="Re-analyze and delete">
          <div className="space-y-3">
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => {
                setAsking('reassess')
              }}
            >
              Re-analyze with current rules
            </button>
            <input
              className="field w-full"
              aria-label="Reason for deletion"
              placeholder="Reason for deletion"
              maxLength={500}
              value={deleteReason}
              onChange={(e) => {
                setDeleteReason(e.target.value)
              }}
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void run(() => downloadReport(data.id, 'json', true))}
              >
                Export full record first
              </button>
              <button
                type="button"
                className="btn text-bad"
                disabled={busy || deleteReason.trim().length < 5}
                onClick={() => {
                  setAsking('delete')
                }}
              >
                Delete case
              </button>
            </div>
          </div>
        </Panel>
      </div>
      <div className="min-w-0 space-y-4">
        <Panel title="Notes">
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault()
              apply(
                () => api.addNote(data.id, note),
                () => {
                  setNote('')
                },
              )
            }}
          >
            <textarea
              className="field w-full"
              aria-label="Note"
              placeholder="What did you find, and what should happen next?"
              rows={3}
              maxLength={5000}
              value={note}
              onChange={(e) => {
                setNote(e.target.value)
              }}
            />
            <div className="flex flex-wrap items-center gap-3">
              <button className="btn btn-primary" disabled={busy || !note.trim()}>
                Add note
              </button>
              <p className="text-muted text-xs">Notes cannot be edited.</p>
            </div>
          </form>
          {data.notes.length === 0 && <p className="text-muted mt-4">No notes yet.</p>}
          {data.notes.map((n) => (
            <article key={n.id} className="border-line mt-4 border-t pt-3">
              <p className="text-muted text-xs">
                {n.author}, {when(n.created_at)}
              </p>
              <p className="[overflow-wrap:anywhere] whitespace-pre-wrap">{n.text}</p>
            </article>
          ))}
        </Panel>
      </div>
      {asking === 'delete' && (
        <ConfirmDialog
          title={`Delete case ${String(data.id)} permanently?`}
          confirm="Delete permanently"
          onClose={() => {
            setAsking(null)
          }}
          onConfirm={() => {
            setAsking(null)
            void run(async () => {
              await api.remove(data.id, deleteReason)
              window.location.hash = '#/cases'
            })
          }}
        >
          This removes the stored email, notes and timeline and cannot be undone. An audit entry
          keeps the case number, file hash and your reason.
        </ConfirmDialog>
      )}
      {asking === 'reassess' && (
        <ConfirmDialog
          title="Re-analyze the preserved evidence?"
          confirm="Re-analyze"
          onClose={() => {
            setAsking(null)
          }}
          onConfirm={() => {
            setAsking(null)
            apply(() => api.reassess(data.id))
          }}
        >
          The score and verdict may change. Earlier assessments stay in the history.
        </ConfirmDialog>
      )}
    </div>
  )
}

export function Timeline({ data }: { data: CaseDetail }) {
  return (
    <div className="space-y-4">
      {data.history.length > 0 && (
        <Panel title="Assessment history" flush>
          <Table head={['Time', 'Rules', 'Score', 'Verdict']}>
            {data.history.map((h, i) => (
              <tr key={i}>
                <td data-label="Time">
                  <span>{when(h.at)}</span>
                </td>
                <td data-label="Rules">{h.rule_version}</td>
                <td data-label="Score">{h.score}</td>
                <td data-label="Verdict">
                  <span>{VERDICTS[h.verdict].label}</span>
                </td>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      <Panel title="Case timeline" flush>
        {data.timeline.length === 0 ? (
          <Empty title="No events yet" />
        ) : (
          <Table head={['Time', 'Analyst', 'Event', 'Detail']}>
            {data.timeline.map((e) => (
              <tr key={e.id}>
                <td data-label="Time" className="text-muted text-xs lg:whitespace-nowrap">
                  <span>{when(e.at)}</span>
                </td>
                <td data-label="Analyst">
                  <span>{e.actor}</span>
                </td>
                <td data-label="Event" className="lg:whitespace-nowrap">
                  <span>{words(e.event)}</span>
                </td>
                <td data-label="Detail">
                  <span className="[overflow-wrap:anywhere]">{e.detail}</span>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
    </div>
  )
}
