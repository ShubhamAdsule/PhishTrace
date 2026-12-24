import { useContext, useRef, useState } from 'react'
import { api } from '../api/client.ts'
import type { CaseDetail } from '../api/types.ts'
import { Attack, Playbooks, Related, Reports } from '../components/Analysis.tsx'
import {
  Attachments,
  Authentication,
  EmailDetails,
  Message,
  Routing,
  Urls,
} from '../components/CaseViews.tsx'
import ExecutableWarning from '../components/ExecutableWarning.tsx'
import Graph from '../components/Graph.tsx'
import Icon from '../components/Icon.tsx'
import Indicators from '../components/Indicators.tsx'
import Intel from '../components/Intel.tsx'
import Manage, { Timeline } from '../components/Manage.tsx'
import Overview from '../components/Overview.tsx'
import Results from '../components/Results.tsx'
import SectionNav from '../components/SectionNav.tsx'
import { LedgerBar } from '../components/ScoreLedger.tsx'
import {
  CopyButton,
  ErrorNote,
  Loading,
  PriorityBadge,
  StatusBadge,
  VerdictBadge,
} from '../components/ui.tsx'
import { Collapsible } from '../collapsible.ts'
import { analysisCounts, enrichmentText } from '../coverage.ts'
import { FocusMode } from '../focus.ts'
import { useAction, useLoad } from '../hooks.ts'
import { useStoredFlag } from '../prefs.ts'
import { VERDICTS, words } from '../labels.ts'
import { GROUPS, ORDER, type Section } from '../sections.ts'

function Metric({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-muted mb-1 text-xs">{label}</dt>
      <dd className="font-medium">{children}</dd>
    </div>
  )
}

function Workspace({
  data,
  onChange,
  reload,
}: {
  data: CaseDetail
  onChange: (value: CaseDetail) => void
  reload: () => void
}) {
  const [section, setSection] = useState<Section>('Overview')
  const [advanced, setAdvanced] = useState(false)
  const [integrity, setIntegrity] = useState<boolean | null>(null)
  const { busy, error, run } = useAction()
  const { assessment, analysis } = data
  const { focus, setFocus } = useContext(FocusMode)
  const [navHidden, setNavHidden] = useStoredFlag('phishtrace.nav.hidden', false)
  const content = useRef<HTMLElement>(null)
  // Bring the new section into view when the reader has scrolled past its top.
  const select = (next: Section) => {
    setSection(next)
    const top = content.current?.getBoundingClientRect().top ?? 0
    if (top < 0) content.current?.scrollIntoView()
  }
  const open = (next: Section) => {
    setAdvanced(true)
    select(next)
  }
  const toggleAdvanced = () => {
    if (advanced) setFocus(false)
    setAdvanced(!advanced)
  }
  const counts: Partial<Record<Section, number>> = {
    URLs: analysis.urls.length,
    Attachments: analysis.attachments.length,
    'Related cases': data.related.length,
  }

  const views: Record<Section, () => React.ReactNode> = {
    Overview: () => <Overview data={data} />,
    'Case management': () => <Manage data={data} onChange={onChange} />,
    'Email details': () => <EmailDetails data={data} />,
    Authentication: () => <Authentication data={data} />,
    'Headers and routing': () => <Routing data={data} />,
    'Message content': () => <Message data={data} />,
    URLs: () => <Urls data={data} />,
    Attachments: () => <Attachments data={data} />,
    'IOC explorer': () => <Indicators data={data} onChange={onChange} />,
    'Threat intelligence': () => (
      <Intel
        data={data}
        onLookUp={() => {
          select('IOC explorer')
        }}
      />
    ),
    'Investigation graph': () => <Graph caseId={data.id} />,
    'Related cases': () => <Related data={data} />,
    'MITRE ATT&CK': () => <Attack data={data} />,
    Playbooks: () => <Playbooks data={data} onChange={onChange} />,
    Timeline: () => <Timeline data={data} />,
    Reports: () => <Reports data={data} reload={reload} />,
  }

  return (
    <div className="space-y-4">
      <section className="panel" aria-label="Case summary">
        <div className="panel-body space-y-2.5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1 basis-72">
              <h1 className="text-lg [overflow-wrap:anywhere]">{data.title}</h1>
              <p className="evidence text-muted">{data.sender || 'No sender'}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              {advanced && (
                <button
                  type="button"
                  className="btn hidden md:inline-flex"
                  aria-pressed={focus}
                  title="Hide both sidebars. Press Escape to leave."
                  onClick={() => {
                    setFocus(!focus)
                  }}
                >
                  <Icon name={focus ? 'collapse' : 'expand'} />
                  {focus ? 'Exit focus mode' : 'Focus mode'}
                </button>
              )}
              <button
                type="button"
                className="btn"
                onClick={() => {
                  open('Case management')
                }}
              >
                Triage and notes
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    setIntegrity((await api.integrity(data.id)).verified)
                    reload()
                  })
                }
              >
                <Icon name="shield" />
                Verify evidence
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  open('Reports')
                }}
              >
                Report and export
              </button>
              <button
                type="button"
                className="btn"
                aria-expanded={advanced}
                onClick={toggleAdvanced}
              >
                {advanced ? 'Back to results' : 'Advanced investigation'}
              </button>
            </div>
          </div>
          {advanced && (
            <dl
              className={`tone-${VERDICTS[data.verdict].tone} border-line grid grid-cols-2 gap-3 border-y py-2.5 sm:grid-cols-4 ${section === 'Overview' ? '' : 'xl:grid-cols-6'}`}
            >
              <Metric label="Verdict">
                <VerdictBadge verdict={data.verdict} overridden={data.overridden} />
              </Metric>
              <Metric label="Risk score">
                <span className="text-tone text-2xl leading-none font-semibold tabular-nums">
                  {assessment.total}
                </span>
                <span className="text-muted text-xs"> / 100</span>
                <div className="mt-1 max-w-40">
                  <LedgerBar assessment={assessment} />
                </div>
              </Metric>
              <Metric label="Evidence confidence">
                {data.overridden ? 'Set by analyst' : words(assessment.confidence)}
              </Metric>
              {section !== 'Overview' && (
                <>
                  <Metric label="Analysis coverage">
                    {assessment.coverage === null
                      ? 'Not measured'
                      : `${String(assessment.coverage)}%`}
                    <span className="text-muted block text-xs font-normal">
                      {analysisCounts(data)}
                    </span>
                  </Metric>
                  <Metric label="IOC enrichment">
                    {data.enrichment_coverage.percent === null
                      ? 'N/A'
                      : `${String(data.enrichment_coverage.percent)}%`}
                    <span className="text-muted block text-xs font-normal">
                      {enrichmentText(data)}
                    </span>
                  </Metric>
                </>
              )}
              <Metric label="Priority">
                <PriorityBadge priority={data.priority} />
              </Metric>
            </dl>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted text-xs">Investigation #{data.id}</span>
            <StatusBadge status={data.status} />
            <span className="badge">{data.assignee || 'Unassigned'}</span>
            {data.category !== 'unclassified' && (
              <span className="badge">{words(data.category)}</span>
            )}
            {data.tags.map((t) => (
              <span key={t} className="badge">
                {t}
              </span>
            ))}
            <span className="text-muted flex min-w-0 items-center gap-1">
              <span className="evidence" title={analysis.sha256}>
                SHA-256 {analysis.sha256.slice(0, 16)}…
              </span>
              <CopyButton value={analysis.sha256} label="Copy SHA-256" />
            </span>
          </div>
        </div>
        {advanced && data.override && (
          <p className="border-line border-t px-4 py-2.5">
            <span className="text-muted">{data.override.analyst}: </span>
            <span className="[overflow-wrap:anywhere]">{data.override.reason}</span>
          </p>
        )}
      </section>
      <ExecutableWarning data={data} />
      <ErrorNote message={error} />
      {integrity !== null && (
        <p
          role="status"
          className={`badge tone-${integrity ? 'ok' : 'bad'} px-3 py-2 whitespace-normal`}
        >
          {integrity
            ? 'The stored file matches its SHA-256.'
            : 'The stored file does not match its SHA-256. Treat this evidence as altered.'}
        </p>
      )}
      {!advanced && (
        <Results
          data={data}
          onLookups={() => {
            open('IOC explorer')
          }}
        />
      )}
      {advanced && (
        <div
          className={`grid items-start gap-4 ${focus ? '' : navHidden ? 'lg:grid-cols-[2.75rem_minmax(0,1fr)]' : 'lg:grid-cols-[14rem_minmax(0,1fr)]'}`}
        >
          <SectionNav
            current={section}
            onSelect={select}
            counts={counts}
            hidden={navHidden}
            onHidden={setNavHidden}
          />
          <section ref={content} aria-label={section} className="min-w-0 scroll-mt-20 space-y-4">
            <header className="border-line flex items-center gap-3 border-b pb-2">
              <span className="bg-accent/10 text-accent rounded-md p-2">
                <Icon
                  name={GROUPS.find((g) => g.sections.some((n) => n === section))?.icon ?? 'file'}
                />
              </span>
              <h2 className="text-lg">{section}</h2>
            </header>
            <Collapsible value={true} key={section}>
              {views[section]()}
            </Collapsible>
            <nav aria-label="Previous and next section" className="flex justify-between gap-2">
              {[-1, 1].map((step) => {
                const next = ORDER[ORDER.indexOf(section) + step]
                return next ? (
                  <button
                    key={step}
                    type="button"
                    className={`btn ${step === 1 ? 'ml-auto' : ''}`}
                    onClick={() => {
                      select(next)
                    }}
                  >
                    {step === 1 ? 'Next' : 'Previous'}: {next}
                  </button>
                ) : null
              })}
            </nav>
          </section>
        </div>
      )}
    </div>
  )
}

export default function CasePage({ id, duplicate }: { id: number; duplicate: boolean }) {
  const found = useLoad(`case/${String(id)}`, () => api.case(id))
  if (found.error) return <ErrorNote message={found.error} onRetry={found.reload} />
  if (!found.data) return <Loading label="Loading investigation…" />
  return (
    <>
      {duplicate && (
        <p role="status" className="badge tone-warn mb-3 px-3 py-2 whitespace-normal">
          This exact message was already uploaded. Showing the existing case.
        </p>
      )}
      <Workspace data={found.data} onChange={found.set} reload={found.reload} />
    </>
  )
}
