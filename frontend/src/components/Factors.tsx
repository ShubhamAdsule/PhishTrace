import { useState } from 'react'
import type { CaseDetail } from '../api/types.ts'
import { words, type Tone } from '../labels.ts'
import Icon, { type IconName } from './Icon.tsx'
import { CopyButton, Empty, Panel } from './ui.tsx'

type Assessment = CaseDetail['assessment']
type Item = Assessment['items'][number]

const RANK = ['info', 'low', 'medium', 'high', 'critical']
const TONES: Record<Item['severity'], Tone> = {
  critical: 'bad',
  high: 'bad',
  medium: 'warn',
  low: 'info',
  info: 'none',
}
const CATEGORY_ICONS: Record<string, IconName> = {
  sender: 'mail',
  authentication: 'shield',
  routing: 'server',
  url: 'link',
  html: 'code',
  attachment: 'clip',
  content: 'file',
  intel: 'globe',
}

/** Why the applied points differ from the rule's nominal points. */
function reason(item: Item): string {
  if (item.adjustment) return item.adjustment
  if (item.rule_points === 0) return 'Informational rule, carries no points'
  return 'Category limit reached'
}

function Points({ item }: { item: Item }) {
  const full = item.points === item.rule_points && item.points > 0
  return (
    <span className="shrink-0 text-right tabular-nums">
      {item.points > 0 ? (
        <span className="font-semibold">+{item.points}</span>
      ) : (
        <span className="font-semibold">Not counted</span>
      )}
      {!full && (
        <span className="text-muted block max-w-40 text-xs">
          {item.rule_points > 0 && `Nominal ${String(item.rule_points)}. `}
          {reason(item)}
        </span>
      )}
    </span>
  )
}

const HASH = /\b([a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/i

/** Evidence text, with a long hash shortened until asked for. */
function Evidence({ text }: { text: string }) {
  const [full, setFull] = useState(false)
  const hash = HASH.exec(text)?.[0]
  const shown = hash && !full ? text.replace(hash, `${hash.slice(0, 10)}…${hash.slice(-6)}`) : text
  return (
    <div className="bg-paper mt-1.5 flex flex-wrap items-center gap-2 rounded px-2.5 py-1.5">
      <p className="evidence mr-auto min-w-0">{shown}</p>
      {hash && (
        <>
          <button
            type="button"
            className="link cursor-pointer text-xs"
            aria-pressed={full}
            onClick={() => {
              setFull(!full)
            }}
          >
            {full ? 'Shorten hash' : 'Full hash'}
          </button>
          <CopyButton value={hash} label="Copy hash" />
        </>
      )}
    </div>
  )
}

function Finding({
  item,
  open,
  onToggle,
}: {
  item: Item
  open: boolean
  onToggle: () => void
}) {
  const id = `finding-${item.rule_id}`
  return (
    <li>
      <h3 className="text-[0.9375rem]">
        <button
          type="button"
          className="hover:bg-raised flex w-full cursor-pointer items-start gap-3 px-4 py-3 text-left"
          aria-expanded={open}
          aria-controls={id}
          onClick={onToggle}
        >
          <Icon
            name="chevron"
            className={`text-muted mt-1 size-3.5 ${open ? 'rotate-90' : ''}`}
          />
          <span className="min-w-0 flex-1">
            {item.title}
            <span className={`badge tone-${TONES[item.severity]} ml-2`}>{words(item.severity)}</span>
          </span>
          <Points item={item} />
        </button>
      </h3>
      <div id={id} hidden={!open} className="space-y-1.5 px-4 pb-3 pl-10">
        <p className="text-muted text-xs">Rule {item.rule_id}</p>
        {item.description && <p>{item.description}</p>}
        {item.evidence.map((e, i) => (
          <Evidence key={i} text={e} />
        ))}
        {item.next_step && (
          <p>
            <span className="font-semibold">Next step: </span>
            {item.next_step}
          </p>
        )}
        {item.source && <p className="text-muted text-xs">Evidence source: {item.source}</p>}
      </div>
    </li>
  )
}

function group(items: Item[]) {
  const found = new Map<string, Item[]>()
  for (const item of items) found.set(item.category, [...(found.get(item.category) ?? []), item])
  return [...found].map(([category, rows]) => ({
    category,
    rows,
    applied: rows.reduce((sum, i) => sum + i.points, 0),
    worst: Math.max(...rows.map((i) => RANK.indexOf(i.severity))),
  }))
}

function Totals({ assessment }: { assessment: Assessment }) {
  const nominal = assessment.items.reduce((sum, i) => sum + i.rule_points, 0)
  const applied = assessment.items.reduce((sum, i) => sum + i.points, 0)
  return (
    <div className="border-line border-t px-4 py-3 text-xs">
      <p className="tabular-nums">
        Nominal {nominal}. After correlation and category limits {applied}. Final score{' '}
        {assessment.total}
        {applied > 100 ? ', capped at 100.' : '.'}
      </p>
      <details className="mt-1.5">
        <summary className="text-muted">How to read risk, confidence and coverage</summary>
        <dl className="mt-1.5 space-y-1">
          <div>
            <dt className="inline font-semibold">Risk score: </dt>
            <dd className="inline">
              points from the rules that matched, out of 100. It is not a probability.
            </dd>
          </div>
          <div>
            <dt className="inline font-semibold">Confidence: </dt>
            <dd className="inline">
              how many independent kinds of evidence support the score, or whether a provider
              corroborates it. A low score with low confidence does not mean safe.
            </dd>
          </div>
          <div>
            <dt className="inline font-semibold">Analysis coverage: </dt>
            <dd className="inline">
              the share of applicable analysis categories that could be assessed. Categories with
              nothing to look at are left out; missing information counts against it. External
              lookups do not change it.
            </dd>
          </div>
          <div>
            <dt className="inline font-semibold">IOC enrichment coverage: </dt>
            <dd className="inline">
              the share of distinct eligible indicators with at least one completed external
              lookup.
            </dd>
          </div>
        </dl>
      </details>
    </div>
  )
}

function flip(set: Set<string>, key: string): Set<string> {
  const next = new Set(set)
  if (!next.delete(key)) next.add(key)
  return next
}

/** The five strongest findings first, or every finding by category. Never both at once. */
export default function Factors({ assessment }: { assessment: Assessment }) {
  const groups = group(assessment.items)
  const top = [...assessment.items]
    .sort((a, b) => b.points - a.points || RANK.indexOf(b.severity) - RANK.indexOf(a.severity))
    .slice(0, 5)
  const [all, setAll] = useState(false)
  const [open, setOpen] = useState(() => new Set<string>())
  const [detail, setDetail] = useState(() => new Set<string>())
  const finding = (item: Item) => (
    <Finding
      key={item.rule_id}
      item={item}
      open={detail.has(item.rule_id)}
      onToggle={() => {
        setDetail(flip(detail, item.rule_id))
      }}
    />
  )
  const total = assessment.items.length
  return (
    <Panel
      title={all ? 'Contributing factors' : 'Key findings'}
      flush
      actions={
        groups.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {all && (
              <>
                <button
                  type="button"
                  className="btn btn-quiet"
                  onClick={() => {
                    setOpen(new Set(groups.map((g) => g.category)))
                    setDetail(new Set(assessment.items.map((i) => i.rule_id)))
                  }}
                >
                  Expand all
                </button>
                <button
                  type="button"
                  className="btn btn-quiet"
                  onClick={() => {
                    setOpen(new Set())
                    setDetail(new Set())
                  }}
                >
                  Collapse all
                </button>
              </>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => {
                setAll(!all)
              }}
            >
              {all ? 'Show key findings' : `View all findings (${String(total)})`}
            </button>
          </div>
        )
      }
    >
      {groups.length === 0 && (
        <Empty title="No scoring rule matched" icon="help">
          This does not show that the message is safe.
        </Empty>
      )}
      {!all && <ul className="divide-line divide-y">{top.map(finding)}</ul>}
      {all &&
        groups.map((g) => {
          const expanded = open.has(g.category)
          const id = `factors-${g.category}`
          const worst = RANK[g.worst] as Item['severity']
          return (
            <section key={g.category} className={`cat-${g.category} border-line border-b`}>
              <h3 className="text-[0.9375rem]">
                <button
                  type="button"
                  className="hover:bg-raised flex w-full cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 text-left"
                  aria-expanded={expanded}
                  aria-controls={id}
                  onClick={() => {
                    setOpen(flip(open, g.category))
                  }}
                >
                  <Icon
                    name="chevron"
                    className={`text-muted size-3.5 ${expanded ? 'rotate-90' : ''}`}
                  />
                  <span aria-hidden="true" className="cat-fill size-2 rounded-full" />
                  <Icon name={CATEGORY_ICONS[g.category] ?? 'alert'} />
                  <span className="mr-auto">{words(g.category)}</span>
                  <span className="text-muted text-xs font-normal">
                    {g.rows.length} {g.rows.length === 1 ? 'finding' : 'findings'}
                  </span>
                  <span className={`badge tone-${TONES[worst]}`}>{words(worst)}</span>
                  <span className="w-10 text-right tabular-nums">+{g.applied}</span>
                </button>
              </h3>
              <ul id={id} hidden={!expanded} className="divide-line border-line divide-y border-t">
                {g.rows.map(finding)}
              </ul>
            </section>
          )
        })}
      {groups.length > 0 && <Totals assessment={assessment} />}
    </Panel>
  )
}
