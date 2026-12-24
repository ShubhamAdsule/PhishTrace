import { useEffect, useRef, useState } from 'react'
import { api } from '../api/client.ts'
import type { CaseDetail, Ioc, ProviderName, Settings } from '../api/types.ts'
import { useAction, useLoad } from '../hooks.ts'
import { words } from '../labels.ts'
import Reputation from './Reputation.tsx'
import { Badge, CopyButton, Empty, ErrorNote, Panel, Table } from './ui.tsx'

const MAX_BULK = 10

const canLookUp = (ioc: Ioc) => ioc.public && ioc.type !== 'email' && ioc.type !== 'message_id'

function LookupDialog({
  iocs,
  providers,
  onClose,
  onConfirm,
}: {
  iocs: Ioc[]
  providers: Settings['providers']
  onClose: () => void
  onConfirm: (chosen: ProviderName[], force: boolean) => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const usable = providers.filter(
    (p) => p.enabled && p.configured && iocs.some((i) => p.types.includes(i.type)),
  )
  const [chosen, setChosen] = useState<ProviderName[]>([])
  const [force, setForce] = useState(false)
  useEffect(() => {
    ref.current?.showModal()
  }, [])

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      className="panel text-ink m-auto max-h-[90dvh] w-[min(34rem,92vw)] overflow-auto p-5 backdrop:bg-black/70"
      aria-label="Confirm lookup"
    >
      <h2>
        {iocs.length === 1
          ? 'Send this indicator for lookup?'
          : `Send ${String(iocs.length)} indicators for lookup?`}
      </h2>
      <ul className="bg-paper border-line my-3 max-h-40 overflow-auto rounded-md border p-3">
        {iocs.map((i) => (
          <li key={i.id} className="evidence">
            {i.value}
          </li>
        ))}
      </ul>
      <p className="text-muted text-sm">
        These exact values are sent to each service you tick. No email or attachment is sent.
        {iocs.some((i) => i.type === 'url') && ' Check URLs for names, addresses or tokens first.'}
      </p>
      {usable.length === 0 ? (
        <p className="text-warn my-3">No configured provider looks up this type. See Settings.</p>
      ) : (
        <fieldset className="my-3">
          <legend className="sr-only">Providers</legend>
          {usable.map((p) => (
            <label key={p.name} className="flex gap-2 py-1 text-sm">
              <input
                type="checkbox"
                checked={chosen.includes(p.name)}
                onChange={(e) => {
                  setChosen(
                    e.target.checked ? [...chosen, p.name] : chosen.filter((n) => n !== p.name),
                  )
                }}
              />
              {words(p.name)} <span className="text-muted">({p.destination})</span>
            </label>
          ))}
        </fieldset>
      )}
      <label className="text-muted flex gap-2 text-xs">
        <input
          type="checkbox"
          checked={force}
          onChange={(e) => {
            setForce(e.target.checked)
          }}
        />
        Query again even if there is an answer from the last 24 hours
      </label>
      <div className="mt-4 flex justify-end gap-2">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button
          type="button"
          className="btn btn-primary"
          disabled={chosen.length === 0}
          onClick={() => {
            onConfirm(chosen, force)
          }}
        >
          Send lookup
        </button>
      </div>
    </dialog>
  )
}

export default function Indicators({
  data,
  onChange,
}: {
  data: CaseDetail
  onChange: (value: CaseDetail) => void
}) {
  const settings = useLoad('settings', api.settings)
  const [selected, setSelected] = useState<Ioc[] | null>(null)
  const [ticked, setTicked] = useState<string[]>([])
  const [query, setQuery] = useState('')
  const [type, setType] = useState('')
  const { busy, error, run } = useAction()
  const { iocs } = data.analysis

  if (iocs.length === 0) {
    return (
      <Panel title="Indicators">
        <Empty title="No indicators found in this message" icon="iocs" />
      </Panel>
    )
  }
  const needle = query.toLowerCase()
  const shown = iocs.filter(
    (i) =>
      (!type || i.type === type) &&
      (i.value.toLowerCase().includes(needle) || i.defanged.toLowerCase().includes(needle)),
  )
  const picked = iocs.filter((i) => ticked.includes(i.id))

  return (
    <>
      <ErrorNote message={error ?? settings.error} />
      <Panel
        title="Indicators"
        actions={
          <p className="text-muted text-xs" role="status">
            {busy ? 'Looking up…' : 'Nothing is sent until you confirm.'}
          </p>
        }
        flush
      >
        <div className="border-line flex flex-wrap gap-2 border-b px-4 py-2">
          <input
            type="search"
            className="field min-w-0 flex-1 basis-40"
            aria-label="Filter indicators"
            placeholder="Filter"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
            }}
          />
          <select
            className="field"
            aria-label="Indicator type"
            value={type}
            onChange={(e) => {
              setType(e.target.value)
            }}
          >
            <option value="">All types</option>
            {[...new Set(iocs.map((i) => i.type))].map((t) => (
              <option key={t} value={t}>
                {words(t)}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn"
            disabled={busy || !settings.data || picked.length === 0 || picked.length > MAX_BULK}
            onClick={() => {
              setSelected(picked)
            }}
          >
            Look up selected ({picked.length} of {MAX_BULK})
          </button>
        </div>
        <Table head={['Select', 'Type', 'Indicator (defanged)', 'Found in', 'Reputation', 'Lookup']}>
          {shown.map((ioc) => (
            <tr key={ioc.id}>
              <td data-label="Select">
                <input
                  type="checkbox"
                  className="accent-accent size-4"
                  aria-label={`Select ${ioc.defanged}`}
                  disabled={!canLookUp(ioc)}
                  checked={ticked.includes(ioc.id)}
                  onChange={(e) => {
                    setTicked(
                      e.target.checked ? [...ticked, ioc.id] : ticked.filter((x) => x !== ioc.id),
                    )
                  }}
                />
              </td>
              <td data-label="Type">
                <Badge>{words(ioc.type)}</Badge>
              </td>
              <td data-label="Indicator" className="max-w-md">
                <div className="flex items-start gap-1">
                  <span className="evidence min-w-0">{ioc.defanged}</span>
                  <CopyButton value={ioc.defanged} label="Copy defanged indicator" />
                </div>
              </td>
              <td data-label="Found in" className="text-muted text-xs">
                <span>{ioc.sources.join(', ')}</span>
              </td>
              <td data-label="Reputation" className="lg:min-w-48">
                <Reputation results={data.enrichments.filter((e) => e.ioc_id === ioc.id)} />
              </td>
              <td data-label="Lookup">
                {canLookUp(ioc) ? (
                  <button
                    type="button"
                    className="btn"
                    disabled={busy || !settings.data}
                    onClick={() => {
                      setSelected([ioc])
                    }}
                  >
                    Look up
                  </button>
                ) : (
                  <span className="text-muted text-xs">
                    {ioc.public ? 'No provider' : 'Kept local'}
                  </span>
                )}
              </td>
            </tr>
          ))}
        </Table>
        {shown.length === 0 && <Empty title="No indicator matches the filter" />}
      </Panel>
      {selected && settings.data && (
        <LookupDialog
          iocs={selected}
          providers={settings.data.providers}
          onClose={() => {
            setSelected(null)
          }}
          onConfirm={(chosen, force) => {
            const ids = selected.map((i) => i.id)
            setSelected(null)
            void run(async () => {
              const [first] = ids
              if (first === undefined) return
              onChange(
                ids.length === 1
                  ? await api.enrich(data.id, first, chosen, force)
                  : await api.enrichBulk(data.id, ids, chosen, force),
              )
              setTicked([])
            })
          }}
        />
      )}
    </>
  )
}
