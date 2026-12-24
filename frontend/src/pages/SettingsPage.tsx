import { useState } from 'react'
import { api } from '../api/client.ts'
import type { ProviderName, Settings } from '../api/types.ts'
import { Badge, ErrorNote, Loading, Panel, Table } from '../components/ui.tsx'
import { useAction, useLoad } from '../hooks.ts'
import { when, words } from '../labels.ts'

const ENV: Record<ProviderName, string> = {
  virustotal: 'PHISHTRACE_VIRUSTOTAL_API_KEY',
  abuseipdb: 'PHISHTRACE_ABUSEIPDB_API_KEY',
  urlhaus: 'PHISHTRACE_URLHAUS_AUTH_KEY',
  phishtank: 'PHISHTRACE_PHISHTANK_APP_KEY',
  rdap: 'No key needed',
  dns: 'No key needed',
  asn: 'No key needed',
}
const KEYLESS: ProviderName[] = ['rdap', 'dns', 'asn']

const PREFIXES: [string, string][] = [
  ['SND', 'sender'],
  ['AUTH', 'authentication'],
  ['RTE', 'routing'],
  ['URL', 'url'],
  ['HTM', 'html'],
  ['ATT', 'attachment'],
  ['TXT', 'content'],
  ['TI', 'intel'],
]

function ProviderTest({ name, disabled }: { name: ProviderName; disabled: boolean }) {
  const [result, setResult] = useState('')
  const { busy, error, run } = useAction()
  return (
    <div className="mt-2">
      <button
        type="button"
        className="btn"
        disabled={busy || disabled}
        title="Sends a harmless public value (example.com or 8.8.8.8) to this provider"
        onClick={() =>
          void run(async () => {
            const { status, summary } = await api.testProvider(name)
            setResult(`${words(status)}: ${summary}`)
          })
        }
      >
        {busy ? 'Testing…' : 'Test with a harmless value'}
      </button>
      <p role="status" className="text-muted mt-1 text-xs">
        {error ?? result}
      </p>
    </div>
  )
}

function Retention({ settings }: { settings: Settings }) {
  const [days, setDays] = useState(String(settings.retention_days))
  const due = useLoad('retention', api.retention)
  const { busy, error, run } = useAction()
  return (
    <Panel title="Retention">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void run(async () => {
            due.set(await api.saveRetention(Number(days) || 0))
          })
        }}
      >
        <label className="text-muted text-xs">
          Flag resolved or closed cases older than (days, 0 is never)
          <input
            type="number"
            min={0}
            max={3650}
            className="field mt-1 block w-32"
            value={days}
            onChange={(e) => {
              setDays(e.target.value)
            }}
          />
        </label>
        <button className="btn" disabled={busy}>
          Save retention
        </button>
      </form>
      <ErrorNote message={error ?? due.error} />
      <p className="text-muted mt-2 text-xs">
        Nothing is deleted automatically. Export, then delete from the case.
      </p>
      {due.data && due.data.length > 0 && (
        <ul className="mt-2">
          {due.data.map((c) => (
            <li key={c.id}>
              <a className="link" href={`#/cases/${String(c.id)}`}>
                #{c.id} {c.title}
              </a>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function Audit() {
  const audit = useLoad('audit', api.audit)
  return (
    <Panel title="Deletion audit log">
      <ErrorNote message={audit.error} />
      {audit.data?.length === 0 && <p className="text-muted text-xs">No cases have been deleted.</p>}
      <ul className="space-y-1">
        {audit.data?.map((a, i) => (
          <li key={i} className="evidence">
            {when(a.at)} {a.actor}: {a.detail}
          </li>
        ))}
      </ul>
    </Panel>
  )
}

function Preferences({
  settings,
  onSaved,
  tab,
}: {
  settings: Settings
  onSaved: (s: Settings) => void
  tab: Tab
}) {
  const [name, setName] = useState(settings.analyst_name)
  const [disabled, setDisabled] = useState(
    settings.providers.filter((p) => !p.enabled).map((p) => p.name),
  )
  const [saved, setSaved] = useState(false)
  const { busy, error, run } = useAction()

  return (
    <form
      className="space-y-4"
      hidden={tab !== 'General' && tab !== 'Threat Intelligence'}
      onSubmit={(e) => {
        e.preventDefault()
        void run(async () => {
          onSaved(await api.saveSettings(name, disabled))
          setSaved(true)
        })
      }}
    >
      <div hidden={tab !== 'General'}>
      <Panel title="Analyst">
        <label className="block max-w-sm">
          <span className="text-muted text-xs">Name shown on notes and timeline entries</span>
          <input
            className="field mt-1 block w-full"
            maxLength={80}
            value={name}
            onChange={(e) => {
              setName(e.target.value)
              setSaved(false)
            }}
          />
        </label>
      </Panel>
      </div>
      <div hidden={tab !== 'Threat Intelligence'}>
      <Panel
        title="Threat intelligence providers"
        actions={<p className="text-muted text-xs">Keys come from .env and are never shown.</p>}
      >
        <ul className="grid gap-3 md:grid-cols-2">
          {settings.providers.map((p) => (
            <li key={p.name} className="border-line bg-paper/60 rounded-md border p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3>{words(p.name)}</h3>
                {p.configured ? (
                  <Badge tone="ok">
                    {KEYLESS.includes(p.name)
                      ? 'No key needed'
                      : p.name === 'phishtank'
                        ? 'Key optional'
                        : 'Key configured'}
                  </Badge>
                ) : (
                  <Badge tone="warn">Key missing</Badge>
                )}
              </div>
              <dl className="mt-3 grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
                <dt className="text-muted text-xs">Sends to</dt>
                <dd className="evidence">{p.destination}</dd>
                <dt className="text-muted text-xs">Looks up</dt>
                <dd className="text-xs">{p.types.map(words).join(', ')}</dd>
                <dt className="text-muted text-xs">Variable</dt>
                <dd className="evidence">{ENV[p.name]}</dd>
              </dl>
              <label className="mt-3 flex items-center gap-2">
                <input
                  type="checkbox"
                  className="accent-accent size-4"
                  checked={!disabled.includes(p.name)}
                  onChange={(e) => {
                    setDisabled(
                      e.target.checked
                        ? disabled.filter((n) => n !== p.name)
                        : [...disabled, p.name],
                    )
                    setSaved(false)
                  }}
                />
                Offer {words(p.name)} for lookups
              </label>
              <ProviderTest name={p.name} disabled={!p.configured || !p.enabled} />
            </li>
          ))}
        </ul>
        <p className="text-muted mt-3 text-xs">Restart the backend after editing .env.</p>
      </Panel>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button className="btn btn-primary" disabled={busy}>
          {busy ? 'Saving…' : 'Save settings'}
        </button>
        <span role="status" className="text-ok">
          {saved ? 'Settings saved.' : ''}
        </span>
      </div>
      <ErrorNote message={error} />
    </form>
  )
}

function Rules({ settings }: { settings: Settings }) {
  return (
    <Panel
      title={`Scoring rules, version ${settings.rule_version}`}
      actions={
        <p className="text-muted text-xs">Likely phishing from 65, suspicious from 35, low risk from 15.</p>
      }
      flush
    >
      {PREFIXES.map(([prefix, category]) => {
        const rules = Object.entries(settings.rule_points).filter(([id]) =>
          id.startsWith(`${prefix}-`),
        )
        return (
          <details key={prefix} className={`cat-${category} border-line border-b last:border-b-0`}>
            <summary className="hover:bg-raised flex items-center gap-3 px-4 py-2.5">
              <span aria-hidden="true" className="cat-fill size-2 rounded-full" />
              <span className="mr-auto font-medium">{words(category)}</span>
              <span className="text-muted text-xs">
                {rules.length} rules, limit {settings.category_caps[category] ?? 'none'}
              </span>
            </summary>
            <Table head={['Rule', 'Points']}>
              {rules.map(([rule, points]) => (
                <tr key={rule}>
                  <td data-label="Rule" className="evidence">
                    {rule}
                  </td>
                  <td data-label="Points" className="tabular-nums">
                    {points}
                  </td>
                </tr>
              ))}
            </Table>
          </details>
        )
      })}
    </Panel>
  )
}

function SplunkTest() {
  const [result, setResult] = useState('')
  const [busy, setBusy] = useState(false)
  const run = () => {
    setBusy(true)
    api
      .testSplunk()
      .then((r) => {
        setResult(r.summary)
      })
      .catch((e: unknown) => {
        setResult(e instanceof Error ? e.message : 'The test failed.')
      })
      .finally(() => {
        setBusy(false)
      })
  }
  return (
    <div className="mt-3 space-y-2">
      <button type="button" className="btn" disabled={busy} onClick={run}>
        Send a test event
      </button>
      <p className="text-muted text-xs">The test event carries no case data.</p>
      {result && <p role="status">{result}</p>}
    </div>
  )
}

const TABS = [
  'General',
  'Threat Intelligence',
  'Splunk Integration',
  'Analysis Limits',
  'Scoring Rules',
  'Storage and Retention',
  'Audit History',
] as const
type Tab = (typeof TABS)[number]

function TabList({ current, onSelect }: { current: Tab; onSelect: (t: Tab) => void }) {
  return (
    <div role="tablist" aria-label="Settings sections" className="border-line flex flex-wrap gap-1 border-b">
      {TABS.map((t, index) => (
        <button
          key={t}
          id={`tab-${String(index)}`}
          type="button"
          role="tab"
          aria-selected={current === t}
          aria-controls="settings-panel"
          tabIndex={current === t ? 0 : -1}
          className="aria-selected:border-accent aria-selected:text-accent -mb-px cursor-pointer border-b-2 border-transparent px-3 py-2"
          onClick={() => {
            onSelect(t)
          }}
          onKeyDown={(e) => {
            const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
            if (!step) return
            const next = (index + step + TABS.length) % TABS.length
            onSelect(TABS[next] ?? 'General')
            document.getElementById(`tab-${String(next)}`)?.focus()
          }}
        >
          {t}
        </button>
      ))}
    </div>
  )
}

export default function SettingsPage() {
  const found = useLoad('settings', api.settings)
  const [tab, setTab] = useState<Tab>('General')
  const data = found.data
  return (
    <>
      <ErrorNote message={found.error} onRetry={found.reload} />
      {found.loading && <Loading />}
      {data && (
        <div className="space-y-4">
          <TabList current={tab} onSelect={setTab} />
          <div
            id="settings-panel"
            role="tabpanel"
            aria-labelledby={`tab-${String(TABS.indexOf(tab))}`}
            className="max-w-5xl space-y-4"
          >
            <Preferences settings={data} onSaved={found.set} tab={tab} />
            {tab === 'General' && (
              <p className="text-muted text-xs">
                Theme and table density are set with the buttons in the top bar.
              </p>
            )}
            {tab === 'Splunk Integration' && (
              <Panel title="Splunk HTTP Event Collector">
                <p className={data.splunk_configured ? 'text-ok' : 'text-muted'}>
                  {data.splunk_configured
                    ? 'Configured. Delivery is checked when you send from a case.'
                    : 'Not configured. It is optional and set only in .env.'}
                </p>
                <p className="evidence">{data.splunk_endpoint}</p>
                {data.splunk_configured && <SplunkTest />}
              </Panel>
            )}
            {tab === 'Analysis Limits' && (
              <Panel title="Analyzer limits">
                <dl className="grid max-w-md grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-2">
                  {Object.entries(data.limits).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-muted">{k}</dt>
                      <dd className="text-right tabular-nums">{v}</dd>
                    </div>
                  ))}
                </dl>
              </Panel>
            )}
            {tab === 'Scoring Rules' && <Rules settings={data} />}
            {tab === 'Storage and Retention' && (
              <>
                <Panel title="Storage">
                  <p className="text-muted text-xs">Data folder</p>
                  <p className="evidence">{data.data_dir}</p>
                </Panel>
                <Retention settings={data} />
              </>
            )}
            {tab === 'Audit History' && <Audit />}
          </div>
        </div>
      )}
    </>
  )
}
