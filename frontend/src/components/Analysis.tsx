import { useState } from 'react'
import { api } from '../api/client.ts'
import type { CaseDetail, Insights } from '../api/types.ts'
import { downloadReport } from '../download.ts'
import { useAction, useLoad, type Loaded } from '../hooks.ts'
import { when, words } from '../labels.ts'
import ConfirmDialog from './ConfirmDialog.tsx'
import { Badge, Empty, ErrorNote, Loading, Panel, StatusBadge, Table, VerdictBadge } from './ui.tsx'

export function Related({ data }: { data: CaseDetail }) {
  return (
    <Panel title="Related investigations" flush>
      {data.related.length === 0 ? (
        <Empty title="No other case shares an indicator with this one" icon="cases" />
      ) : (
        <Table head={['Case', 'Verdict', 'Status', 'Shared indicators']}>
          {data.related.map((r) => (
            <tr key={r.id}>
              <td data-label="Case">
                <div>
                  <a className="link" href={`#/cases/${String(r.id)}`}>
                    #{r.id} {r.title}
                  </a>
                  <p className="text-muted text-xs">{when(r.created_at)}</p>
                </div>
              </td>
              <td data-label="Verdict">
                <VerdictBadge verdict={r.verdict} />
              </td>
              <td data-label="Status">
                <StatusBadge status={r.status} />
              </td>
              <td data-label="Shared">
                <div>
                  {r.shared.map((s) => (
                    <p key={s} className="evidence">
                      {s}
                    </p>
                  ))}
                </div>
              </td>
            </tr>
          ))}
        </Table>
      )}
      <p className="border-line text-muted border-t px-4 py-2 text-xs">
        Shared mail providers and hosting are common. A shared indicator does not by itself show a
        common attacker or that it is malicious.
      </p>
    </Panel>
  )
}

const useInsights = (data: CaseDetail) =>
  useLoad(`insights/${String(data.id)}/${data.updated_at}`, () => api.insights(data.id))

function Waiting({ found }: { found: Loaded<Insights> }) {
  return found.error ? (
    <ErrorNote message={found.error} onRetry={found.reload} />
  ) : (
    <Loading />
  )
}

export function Attack({ data }: { data: CaseDetail }) {
  const found = useInsights(data)
  if (!found.data) return <Waiting found={found} />
  return (
    <Panel title="MITRE ATT&CK mappings" flush>
      {found.data.techniques.length === 0 ? (
        <Empty title="No mapping is supported by the evidence" icon="shield" />
      ) : (
        <ul className="divide-line divide-y">
          {found.data.techniques.map((t) => (
            <li key={t.id} className="space-y-1.5 px-4 py-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <h3>
                  {t.id} {t.name}
                </h3>
                <Badge tone="info">{t.tactic}</Badge>
                <Badge>{words(t.confidence)} confidence</Badge>
              </div>
              <p className="text-muted">{t.justification}</p>
              {t.evidence.map((e, i) => (
                <p key={i} className="evidence bg-paper rounded px-2 py-1">
                  {e}
                </p>
              ))}
              <p className="text-muted evidence">{t.reference}</p>
            </li>
          ))}
        </ul>
      )}
      <p className="border-line text-muted border-t px-4 py-2 text-xs">
        Mappings describe what the message attempts. They do not show that anyone opened it, ran a
        file or gave credentials.
      </p>
    </Panel>
  )
}

export function Playbooks({
  data,
  onChange,
}: {
  data: CaseDetail
  onChange: (value: CaseDetail) => void
}) {
  const found = useInsights(data)
  const [chosen, setChosen] = useState('')
  const { busy, error, run } = useAction()
  if (!found.data) return <Waiting found={found} />
  const { playbooks, suggested_playbooks: suggested } = found.data
  const current = playbooks.find((p) => p.id === (chosen || suggested[0])) ?? playbooks[0]
  if (!current) return <Empty title="No playbooks" />
  const done = current.steps.filter((s) => data.checklist.includes(s.id)).length
  const sections: [string, string[]][] = [
    ['Evidence to gather', current.evidence],
    ['Indicators to look for', current.indicators],
    ['Containment (needs approval)', current.containment],
    ['Escalate when', current.escalation],
    ['Document', current.documentation],
  ]
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2" role="group" aria-label="Playbook">
        {playbooks.map((p) => (
          <button
            key={p.id}
            type="button"
            className="btn aria-pressed:border-accent aria-pressed:text-accent"
            aria-pressed={p.id === current.id}
            onClick={() => {
              setChosen(p.id)
            }}
          >
            {p.name}
            {suggested.includes(p.id) && <Badge tone="info">Suggested</Badge>}
          </button>
        ))}
      </div>
      <ErrorNote message={error} />
      <Panel
        title={current.name}
        actions={
          <p className="text-muted text-xs">
            {done} of {current.steps.length} done
          </p>
        }
      >
        <p className="mb-3">{current.objective}</p>
        <ul className="space-y-2">
          {current.steps.map((s) => (
            <li key={s.id}>
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="accent-accent mt-0.5 size-4"
                  checked={data.checklist.includes(s.id)}
                  disabled={busy}
                  onChange={(e) => {
                    const checklist = e.target.checked
                      ? [...data.checklist, s.id]
                      : data.checklist.filter((x) => x !== s.id)
                    void run(async () => {
                      onChange(await api.update(data.id, { checklist }))
                    })
                  }}
                />
                <span>{s.text}</span>
              </label>
            </li>
          ))}
        </ul>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          {sections.map(([title, items]) => (
            <section key={title}>
              <h3>{title}</h3>
              <ul className="text-muted list-disc pl-4">
                {items.map((i) => (
                  <li key={i}>{i}</li>
                ))}
              </ul>
            </section>
          ))}
        </div>
        <p className="text-muted mt-3 text-xs">PhishTrace takes no containment action itself.</p>
      </Panel>
    </div>
  )
}

export function Reports({ data, reload }: { data: CaseDetail; reload: () => void }) {
  const found = useInsights(data)
  const settings = useLoad('settings', api.settings)
  const [exact, setExact] = useState(false)
  const [asking, setAsking] = useState<'json' | 'csv' | 'splunk' | null>(null)
  const [sent, setSent] = useState('')
  const { busy, error, run } = useAction()

  const save = (kind: 'pdf' | 'json' | 'csv', raw = false) =>
    void run(async () => {
      await downloadReport(data.id, kind, raw)
      reload()
    })
  const structured = (kind: 'json' | 'csv') => {
    if (exact) setAsking(kind)
    else save(kind)
  }

  return (
    <div className="space-y-4">
      <ErrorNote message={error ?? settings.error} />
      <Panel title="Reports and exports">
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => {
              save('pdf')
            }}>
            Download PDF report
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => {
              structured('json')
            }}>
            Export JSON
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => {
              structured('csv')
            }}>
            Export indicators (CSV)
          </button>
        </div>
        <label className="mt-3 flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            className="accent-accent"
            checked={exact}
            onChange={(e) => {
              setExact(e.target.checked)
            }}
          />
          Put exact (live) values in JSON and CSV instead of defanged ones
        </label>
        <p className="text-muted mt-2 text-xs">
          Reports contain addresses and message details. Handle them as confidential.
        </p>
      </Panel>
      <Panel title="Splunk">
        {!settings.data?.splunk_configured ? (
          <p className="text-muted">
            Not configured. Set PHISHTRACE_SPLUNK_HEC_URL and PHISHTRACE_SPLUNK_HEC_TOKEN in .env,
            then restart the backend.
          </p>
        ) : (
          <div className="space-y-2">
            <p className="evidence">{settings.data.splunk_endpoint}</p>
            <button
              type="button"
              className="btn"
              disabled={busy || !found.data}
              onClick={() => {
                setAsking('splunk')
              }}
            >
              Send case summary to Splunk
            </button>
            <p role="status" className="text-ok">
              {sent}
            </p>
          </div>
        )}
      </Panel>
      {asking && (
        <ConfirmDialog
          title={asking === 'splunk' ? 'Send this event to Splunk?' : 'Export live values?'}
          confirm={asking === 'splunk' ? 'Send event' : 'Export exact values'}
          onClose={() => {
            setAsking(null)
          }}
          onConfirm={() => {
            const kind = asking
            setAsking(null)
            if (kind !== 'splunk') save(kind, true)
            else
              void run(async () => {
                const { status } = await api.splunk(data.id)
                setSent(status === 'delivered' ? 'Delivered.' : 'This event was already delivered.')
                reload()
              })
          }}
        >
          {asking === 'splunk' ? (
            <pre className="evidence bg-paper max-h-64 overflow-auto rounded p-2 whitespace-pre-wrap">
              {JSON.stringify(found.data?.splunk_preview, null, 2)}
            </pre>
          ) : (
            'The file will contain working links and addresses from a suspicious message. Do not click them.'
          )}
        </ConfirmDialog>
      )}
    </div>
  )
}
