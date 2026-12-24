import { useState } from 'react'
import type { CaseDetail } from '../api/types.ts'
import { words } from '../labels.ts'
import AuthCards from './AuthCards.tsx'
import { Badge, CopyButton, Empty, Panel, Table } from './ui.tsx'

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[8rem_minmax(0,1fr)] sm:gap-y-2">
      {rows.map(([term, value]) => (
        <div key={term} className="contents">
          <dt className="text-muted text-xs sm:pt-0.5">{term}</dt>
          <dd className={value ? 'evidence mb-2 sm:mb-0' : 'text-muted mb-2 sm:mb-0'}>
            {value || 'Not present'}
          </dd>
        </div>
      ))}
    </dl>
  )
}

const list = (addresses: { name: string; address: string }[]) =>
  addresses.map((a) => (a.name ? `${a.name} <${a.address}>` : a.address)).join(', ')

export function EmailDetails({ data }: { data: CaseDetail }) {
  const { metadata: m, warnings, size, sha256, parse_status } = data.analysis
  return (
    <div className="grid items-start gap-4 xl:grid-cols-2">
      <Panel title="Envelope">
        <Facts
          rows={[
            ['From', m.sender ? list([m.sender]) : ''],
            ['Reply-To', list(m.reply_to)],
            ['Return-Path', m.return_path?.address ?? ''],
            ['To', list(m.to)],
            ['Cc', list(m.cc)],
            ['Subject', m.subject],
            ['Date', m.date ?? ''],
            ['Message-ID', m.message_id ?? ''],
          ]}
        />
      </Panel>
      <Panel title="Evidence">
        <Facts
          rows={[
            ['File name', data.filename],
            ['SHA-256', sha256],
            ['Size', `${String(size)} bytes`],
            ['Parsing', words(parse_status)],
          ]}
        />
        {warnings.length > 0 && (
          <ul className="text-warn mt-3 list-disc pl-4 text-xs">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  )
}

/** Email content is only ever placed in text nodes. It is never parsed or rendered as HTML. */
export function Message({ data }: { data: CaseDetail }) {
  const { body_text, html_source } = data.analysis
  const [view, setView] = useState<'text' | 'html'>(body_text ? 'text' : 'html')
  const content = view === 'text' ? body_text : html_source
  return (
      <Panel
        title="Message body"
        actions={
          <div className="flex gap-1" role="group" aria-label="Body format">
            {(['text', 'html'] as const).map((v) => (
              <button
                key={v}
                type="button"
                className="btn btn-quiet aria-pressed:border-accent aria-pressed:text-ink py-1"
                aria-pressed={view === v}
                onClick={() => {
                  setView(v)
                }}
              >
                {v === 'text' ? 'Plain text' : 'HTML source'}
              </button>
            ))}
          </div>
        }
      >
        <p className="text-warn mb-2 text-xs">
          Untrusted content shown as inert text. Do not copy addresses into a browser.
        </p>
        <pre
          className="evidence bg-paper max-h-[34rem] overflow-auto rounded-md p-3 whitespace-pre-wrap"
          tabIndex={0}
          aria-label="Message content"
        >
          {content || `This message has no ${view === 'text' ? 'plain text' : 'HTML'} body.`}
        </pre>
      </Panel>
  )
}

export function Authentication({ data }: { data: CaseDetail }) {
  const { auth_results } = data.analysis
  return (
    <div className="space-y-4">
      <section aria-label="Authentication results">
        <h2 className="mb-2">Authentication, as reported by headers</h2>
        <AuthCards data={data} />
        <p className="text-muted mt-2 text-xs">
          PhishTrace did not verify these. A sender can forge authentication headers.
        </p>
      </section>
      {auth_results.length > 0 && (
        <Panel title="Reported results" flush>
          <Table head={['Method', 'Result', 'Reported by', 'Header and detail']}>
            {auth_results.map((r, i) => (
              <tr key={i}>
                <td data-label="Method">{r.method.toUpperCase()}</td>
                <td data-label="Result">{r.result}</td>
                <td data-label="Reported by" className="evidence">
                  <span>{r.reported_by}</span>
                </td>
                <td data-label="Detail">
                  <div>
                    {r.source_header}
                    <p className="evidence text-muted">{r.detail}</p>
                  </div>
                </td>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </div>
  )
}

export function Routing({ data }: { data: CaseDetail }) {
  const { hops, headers } = data.analysis
  return (
    <div className="space-y-4">
      <Panel title="Route claimed by Received headers">
        {hops.length === 0 ? (
          <Empty title="Route unavailable">There are no Received headers.</Empty>
        ) : (
          <ol>
            {hops.map((h, i) => (
              <li key={h.order} className="relative flex gap-4 pb-5 last:pb-0">
                {i < hops.length - 1 && (
                  <span aria-hidden="true" className="bg-line absolute top-7 bottom-1 left-3 w-px" />
                )}
                <span className="border-line-strong bg-raised flex size-6 shrink-0 items-center justify-center rounded-full border text-xs tabular-nums">
                  {i + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <dl className="grid grid-cols-[3rem_minmax(0,1fr)] gap-x-2">
                    <dt className="text-muted text-xs">From</dt>
                    <dd className="evidence">
                      {h.from_host ?? 'unknown'} {h.from_ip ? `[${h.from_ip}]` : ''}
                    </dd>
                    <dt className="text-muted text-xs">By</dt>
                    <dd className="evidence">{h.by_host ?? 'unknown'}</dd>
                  </dl>
                  <p className="text-muted mt-1 text-xs">
                    {h.timestamp ?? 'No readable time'}
                    {h.delay_seconds !== null && `, ${String(h.delay_seconds)} s after previous`}
                    {h.protocol && `, ${h.protocol}`}
                  </p>
                  {h.warnings.length > 0 && (
                    <div className="my-1 flex flex-wrap gap-1">
                      {h.warnings.map((w) => (
                        <Badge key={w} tone="warn">
                          {w}
                        </Badge>
                      ))}
                    </div>
                  )}
                  <details>
                    <summary className="text-muted text-xs">Raw header</summary>
                    <p className="evidence bg-paper mt-1 rounded px-2 py-1">{h.raw}</p>
                  </details>
                </div>
              </li>
            ))}
          </ol>
        )}
      </Panel>
      <Panel title="All headers" flush defaultOpen={data.analysis.headers.length <= 20}>
        <Table head={['Name', 'Value']}>
          {headers.map((h, i) => (
            <tr key={i}>
              <td data-label="Name" className="lg:whitespace-nowrap">
                <span className="[overflow-wrap:anywhere]">{h.name}</span>
              </td>
              <td data-label="Value" className="evidence">
                <span>{h.value}</span>
              </td>
            </tr>
          ))}
        </Table>
      </Panel>
    </div>
  )
}

export function Urls({ data }: { data: CaseDetail }) {
  const { urls } = data.analysis
  return (
      <Panel
        title="Links and remote resources"
        actions={<p className="text-muted text-xs">Read from the message only. None were visited.</p>}
        flush
      >
        {urls.length === 0 ? (
          <Empty title="No links found" />
        ) : (
          <Table head={['Destination (defanged)', 'Found in', 'Observations']}>
            {urls.map((u, i) => (
              <tr key={i}>
                <td data-label="Destination" className="max-w-2xl">
                  <div>
                    <span className="evidence">{u.defanged}</span>
                    <CopyButton value={u.defanged} label="Copy defanged URL" />
                    {u.link_text && <p className="text-muted text-xs">Shown as: {u.link_text}</p>}
                  </div>
                </td>
                <td data-label="Found in" className="text-muted">
                  <span>{u.source}</span>
                </td>
                <td data-label="Observations">
                  <div className="flex flex-wrap gap-1">
                    {u.flags.length === 0 && <span className="text-muted">None</span>}
                    {u.flags.map((f) => (
                      <Badge key={f} tone="warn">
                        {words(f)}
                      </Badge>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
  )
}

export function Attachments({ data }: { data: CaseDetail }) {
  const { attachments } = data.analysis
  return (
      <Panel
        title="Attachments"
        actions={<p className="text-muted text-xs">Inspected as bytes. None were opened or run.</p>}
        flush
      >
        {attachments.length === 0 && <Empty title="No attachments" />}
        {attachments.map((a) => (
          <article key={a.sha256 + a.filename} className="border-line border-b last:border-b-0">
            <div className="p-4">
              <div className="mb-3 flex flex-wrap items-center gap-2">
                <h3 className="evidence mr-2 text-sm">{a.filename}</h3>
                {a.flags.map((f) => (
                  <Badge key={f} tone="warn">
                    {words(f)}
                  </Badge>
                ))}
              </div>
              <Facts
                rows={[
                  ['Detected type', a.detected_type],
                  ['Declared type', a.declared_type],
                  ['Size', `${String(a.size)} bytes`],
                  ['SHA-256', a.sha256],
                  ['SHA-1', a.sha1],
                  ['MD5', a.md5],
                  ...Object.entries(a.metadata),
                ]}
              />
              {a.extracted_urls.length > 0 && (
                <div className="mt-3">
                  <p className="text-muted text-xs">Links found inside (not visited)</p>
                  {a.extracted_urls.map((u) => (
                    <p key={u} className="evidence">
                      {u.replace(/^http/i, 'hxxp').replaceAll('.', '[.]')}
                    </p>
                  ))}
                </div>
              )}
              {a.notes.map((n) => (
                <p key={n} className="text-warn mt-2 text-xs">
                  {n}
                </p>
              ))}
            </div>
            {a.archive_entries.length > 0 && (
              <div className="border-line border-t">
                <Table head={['Inside the archive', 'Bytes', 'Notes']}>
                  {a.archive_entries.map((e, i) => (
                    <tr key={i}>
                      <td data-label="Entry" className="evidence">
                        <span>{e.name}</span>
                      </td>
                      <td data-label="Bytes" className="tabular-nums">
                        {e.size}
                      </td>
                      <td data-label="Notes">
                        <span>
                          {[e.risky && 'Can run code', e.encrypted && 'Encrypted']
                            .filter(Boolean)
                            .join(', ') || 'None'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </Table>
              </div>
            )}
          </article>
        ))}
      </Panel>
  )
}
