import { useState } from 'react'
import { api } from '../api/client.ts'
import type { CaseDetail } from '../api/types.ts'
import { useAction, useLoad } from '../hooks.ts'
import { VERDICTS } from '../labels.ts'
import { MAX_QUEUE, problemWith } from '../intake.ts'
import Icon from './Icon.tsx'
import { Badge, ErrorNote, Panel } from './ui.tsx'

const openCase = (found: CaseDetail) => {
  window.location.hash = `#/cases/${String(found.id)}${found.duplicate ? '/duplicate' : ''}`
}

interface Item {
  key: string
  file: File
  state: 'waiting' | 'working' | 'done' | 'failed'
  message: string
  result?: CaseDetail
}

/** Uploads run one at a time, so one bad message cannot stop the others. */
function useQueue() {
  const [items, setItems] = useState<Item[]>([])
  const [busy, setBusy] = useState(false)

  const update = (key: string, change: Partial<Item>) => {
    setItems((all) => all.map((i) => (i.key === key ? { ...i, ...change } : i)))
  }

  const add = async (files: File[]) => {
    const batch: Item[] = files.map((file, n) => {
      const problem = problemWith(file)
      return {
        key: `${String(Date.now())}-${String(n)}`,
        file,
        state: problem ? 'failed' : 'waiting',
        message: problem ?? '',
      }
    })
    setItems(batch)
    setBusy(true)
    for (const item of batch.filter((i) => i.state === 'waiting')) {
      update(item.key, { state: 'working' })
      try {
        const result = await api.upload(item.file)
        update(item.key, { state: 'done', result })
        if (batch.length === 1) openCase(result)
      } catch (error) {
        const message = error instanceof Error ? error.message : 'Upload failed.'
        update(item.key, { state: 'failed', message })
      }
    }
    setBusy(false)
  }
  return { items, busy, add }
}

export default function Intake() {
  const queue = useQueue()
  const sample = useAction()
  const samples = useLoad('samples', api.samples)
  const [dragging, setDragging] = useState(false)
  const [rejected, setRejected] = useState<string | null>(null)
  const [source, setSource] = useState('')
  const [headersOnly, setHeadersOnly] = useState(false)
  const busy = queue.busy || sample.busy

  const upload = (files: File[]) => {
    if (busy || files.length === 0) return
    const tooMany = files.length > MAX_QUEUE
    setRejected(tooMany ? `Add at most ${String(MAX_QUEUE)} files at a time.` : null)
    if (!tooMany) void queue.add(files)
  }

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <div className="min-w-0 space-y-4">
        <Panel title="Upload suspicious email">
          <div
            className={`flex min-h-44 flex-col items-center justify-center gap-3 rounded-md border border-dashed p-5 text-center transition-colors ${
              dragging ? 'border-accent bg-accent/10' : 'border-line-strong'
            }`}
            onDragOver={(e) => {
              e.preventDefault()
              setDragging(true)
            }}
            onDragLeave={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false)
            }}
            onDrop={(e) => {
              e.preventDefault()
              setDragging(false)
              upload([...e.dataTransfer.files])
            }}
          >
            <Icon name="upload" className="text-accent size-7" />
            <p className="font-medium">Drag .eml or .msg files here</p>
            <label className="btn btn-primary focus-within:outline-accent focus-within:outline-2 focus-within:outline-offset-2">
              Choose files
              <input
                type="file"
                multiple
                accept=".eml,.msg,message/rfc822"
                className="sr-only"
                disabled={busy}
                onChange={(e) => {
                  upload([...(e.target.files ?? [])])
                  e.target.value = ''
                }}
              />
            </label>
            <p className="text-muted text-xs">
              Up to {MAX_QUEUE} files of 25 MB each. Analyzed on this computer. .msg headers are
              reconstructed, so prefer .eml when you have it.
            </p>
          </div>
          <ErrorNote message={rejected ?? sample.error} />
          {queue.items.length > 0 && (
            <ul className="divide-line mt-3 divide-y" aria-label="Upload queue">
              {queue.items.map((i) => (
                <li key={i.key} className="flex flex-wrap items-center gap-2 py-2">
                  <span className="evidence min-w-0 flex-1">{i.file.name}</span>
                  {i.state === 'waiting' && <Badge>Waiting</Badge>}
                  {i.state === 'working' && <Badge tone="info">Analyzing…</Badge>}
                  {i.state === 'failed' && (
                    <span role="alert" className="text-bad text-xs">
                      {i.message}
                    </span>
                  )}
                  {i.result && (
                    <>
                      <Badge tone={VERDICTS[i.result.verdict].tone}>
                        {VERDICTS[i.result.verdict].label}
                      </Badge>
                      {i.result.duplicate && <Badge tone="warn">Already uploaded</Badge>}
                      <a className="btn" href={`#/cases/${String(i.result.id)}`}>
                        Open case {i.result.id}
                      </a>
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Paste raw source">
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault()
              const name = headersOnly ? 'headers-only.eml' : 'pasted-source.eml'
              const text = headersOnly ? `${source.trim()}\r\n\r\n` : source
              upload([new File([text], name, { type: 'message/rfc822' })])
            }}
          >
            <textarea
              className="field evidence w-full"
              aria-label="Raw email source or headers"
              placeholder="Paste the full message source, or only its headers"
              rows={6}
              value={source}
              onChange={(e) => {
                setSource(e.target.value)
              }}
            />
            <div className="flex flex-wrap items-center gap-3">
              <button className="btn btn-primary" disabled={busy || source.trim().length < 10}>
                Analyze pasted text
              </button>
              <label className="flex items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  className="accent-accent"
                  checked={headersOnly}
                  onChange={(e) => {
                    setHeadersOnly(e.target.checked)
                  }}
                />
                Headers only
              </label>
              <p className="text-muted text-xs">
                Pasting can change line endings, so the hash may differ from the original file.
              </p>
            </div>
          </form>
        </Panel>
      </div>
      <Panel title="Synthetic samples" flush>
        <ErrorNote message={samples.error} onRetry={samples.reload} />
        <ul className="divide-line divide-y">
          {samples.data?.map((s) => (
            <li key={s.name}>
              <button
                type="button"
                className="hover:bg-raised flex w-full cursor-pointer items-center gap-3 px-4 py-3.5 text-left transition-colors disabled:cursor-default disabled:opacity-50"
                disabled={busy}
                onClick={() => {
                  setRejected(null)
                  void sample.run(async () => {
                    openCase(await api.loadSample(s.name))
                  })
                }}
              >
                <Icon name="mail" className="text-muted" />
                <span className="min-w-0 flex-1">{s.title}</span>
                <Icon name="chevron" className="text-muted" />
              </button>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  )
}
