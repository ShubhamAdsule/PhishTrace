import { useState } from 'react'
import { api } from '../api/client.ts'
import Icon from '../components/Icon.tsx'
import Pager from '../components/Pager.tsx'
import Reputation from '../components/Reputation.tsx'
import { Badge, CopyButton, Empty, ErrorNote, Loading, Table } from '../components/ui.tsx'
import { useLoad } from '../hooks.ts'
import { when, words } from '../labels.ts'

const TYPES = [
  '',
  'url',
  'domain',
  'ipv4',
  'ipv6',
  'email',
  'md5',
  'sha1',
  'sha256',
  'message_id',
]

export default function IocsPage() {
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [raw, setRaw] = useState(false)
  const [page, setPage] = useState(1)
  const params = new URLSearchParams({ page: String(page) })
  if (type) params.set('type', type)
  // Requests stay on 127.0.0.1 and the backend does not log them.
  if (q) params.set('q', q)
  const iocs = useLoad(`iocs?${params.toString()}`, () => api.iocs(params))
  const shown = iocs.data?.items

  return (
    <section className="panel" aria-label="Indicators">
      <div className="panel-head justify-start">
        <label className="field focus-within:border-accent flex min-w-0 flex-1 basis-60 items-center gap-2">
          <Icon name="search" className="text-muted" />
          <input
            className="w-full min-w-0 bg-transparent"
            type="search"
            aria-label="Search indicators"
            placeholder="Search indicators"
            value={q}
            onChange={(e) => {
              setQ(e.target.value)
              setPage(1)
            }}
          />
        </label>
        <label className="text-muted flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            className="accent-accent"
            checked={raw}
            onChange={(e) => {
              setRaw(e.target.checked)
            }}
          />
          Show exact values (not defanged)
        </label>
      </div>
      <div className="border-line flex flex-wrap gap-1 border-b px-4 py-2" role="group" aria-label="Indicator type">
        {TYPES.map((t) => (
          <button
            key={t}
            type="button"
            aria-pressed={type === t}
            className="btn btn-quiet aria-pressed:border-accent aria-pressed:text-ink py-1"
            onClick={() => {
              setType(t)
              setPage(1)
            }}
          >
            {t ? words(t) : 'All types'}
          </button>
        ))}
      </div>
      <ErrorNote message={iocs.error} onRetry={iocs.reload} />
      {iocs.loading && <Loading />}
      {shown &&
        (shown.length === 0 ? (
          <Empty title={q || type ? 'No indicator matches' : 'No indicators yet'} icon="iocs">
            {q || type ? 'Try another type or search.' : 'Indicators are extracted from each case.'}
          </Empty>
        ) : (
          <>
            <Table head={['Type', 'Indicator', 'Found in', 'Seen', 'Cases', 'Reputation']}>
              {shown.map((i) => (
                <tr key={i.id}>
                  <td data-label="Type">
                    <Badge>{words(i.type)}</Badge>
                  </td>
                  <td data-label="Indicator" className="max-w-xl">
                    <div className="flex items-start gap-1">
                      <span className="evidence min-w-0">{raw ? i.value : i.defanged}</span>
                      <CopyButton value={i.defanged} label="Copy defanged indicator" />
                    </div>
                  </td>
                  <td data-label="Found in" className="text-muted text-xs">
                    <span>{i.sources.join(', ')}</span>
                  </td>
                  <td data-label="Seen" className="text-muted text-xs">
                    <span>
                      {i.count} {i.count === 1 ? 'case' : 'cases'}
                      <br />
                      First {when(i.first_seen)}
                      <br />
                      Last {when(i.last_seen)}
                    </span>
                  </td>
                  <td data-label="Cases">
                    <div className="flex flex-wrap gap-1.5">
                      {i.cases.map((c) => (
                        <a key={c.id} className="link" title={c.title} href={`#/cases/${String(c.id)}`}>
                          #{c.id}
                        </a>
                      ))}
                    </div>
                  </td>
                  <td data-label="Reputation">
                    <Reputation results={i.enrichments} />
                  </td>
                </tr>
              ))}
            </Table>
            <Pager
              page={page}
              pageSize={iocs.data?.page_size ?? 50}
              total={iocs.data?.total ?? 0}
              noun="indicator"
              onPage={setPage}
            />
          </>
        ))}
    </section>
  )
}
