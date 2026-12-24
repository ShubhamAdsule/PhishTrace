import { useState } from 'react'
import { api } from '../api/client.ts'
import CaseTable from '../components/CaseTable.tsx'
import Icon from '../components/Icon.tsx'
import Pager from '../components/Pager.tsx'
import { Empty, ErrorNote, Loading } from '../components/ui.tsx'
import { useLoad } from '../hooks.ts'
import { CATEGORIES, PRIORITIES, STATUSES, VERDICTS, words } from '../labels.ts'

const SORTS: [string, string][] = [
  ['created', 'Date added'],
  ['updated', 'Last activity'],
  ['score', 'Risk score'],
  ['priority', 'Priority'],
  ['status', 'Status'],
  ['title', 'Subject'],
]
const PAGE_SIZE = 25

function Select({
  label,
  value,
  options,
  onChange,
}: {
  label: string
  value: string
  options: [string, string][]
  onChange: (value: string) => void
}) {
  return (
    <select
      className="field w-full min-w-0 sm:w-auto"
      aria-label={label}
      value={value}
      onChange={(e) => {
        onChange(e.target.value)
      }}
    >
      <option value="">{label}: any</option>
      {options.map(([v, text]) => (
        <option key={v} value={v}>
          {text}
        </option>
      ))}
    </select>
  )
}

export default function CasesPage({ initial }: { initial: string }) {
  const [filters, setFilters] = useState<Record<string, string>>(() =>
    Object.fromEntries(new URLSearchParams(initial)),
  )
  const [sort, setSort] = useState('created')
  const [ascending, setAscending] = useState(false)
  const [page, setPage] = useState(1)

  const set = (key: string) => (value: string) => {
    setFilters({ ...filters, [key]: value })
    setPage(1)
  }
  const params = new URLSearchParams(Object.entries(filters).filter(([, v]) => v))
  const filtered = params.size > 0
  params.set('sort', sort)
  params.set('order', ascending ? 'asc' : 'desc')
  params.set('page', String(page))
  params.set('page_size', String(PAGE_SIZE))
  const cases = useLoad(`cases?${params.toString()}`, () => api.cases(params))

  const date = (key: string, label: string) => (
    <label className="text-muted flex items-center gap-2 text-xs">
      {label}
      <input
        type="date"
        className="field"
        value={filters[key] ?? ''}
        onChange={(e) => {
          set(key)(e.target.value)
        }}
      />
    </label>
  )

  return (
    <section className="panel" aria-label="Case list">
      <div className="panel-head justify-start">
        <label className="field focus-within:border-accent flex w-full items-center gap-2 sm:w-auto sm:min-w-72 sm:flex-1">
          <Icon name="search" className="text-muted" />
          <input
            className="w-full min-w-0 bg-transparent"
            type="search"
            aria-label="Search cases"
            placeholder="Subject, sender, tag, case number or SHA-256"
            value={filters.q ?? ''}
            onChange={(e) => {
              set('q')(e.target.value)
            }}
          />
        </label>
        <Select
          label="Status"
          value={filters.status ?? ''}
          onChange={set('status')}
          options={[
            ['open', 'Open (not resolved or closed)'],
            ...Object.keys(STATUSES).map((s): [string, string] => [s, words(s)]),
          ]}
        />
        <Select
          label="Verdict"
          value={filters.verdict ?? ''}
          onChange={set('verdict')}
          options={Object.entries(VERDICTS).map(([v, { label }]) => [v, label])}
        />
        <Select
          label="Priority"
          value={filters.priority ?? ''}
          onChange={set('priority')}
          options={Object.keys(PRIORITIES).map((p) => [p, words(p)])}
        />
        <Select
          label="Category"
          value={filters.category ?? ''}
          onChange={set('category')}
          options={CATEGORIES.map((c) => [c, words(c)])}
        />
        {date('created_from', 'From')}
        {date('created_to', 'To')}
        <select
          className="field"
          aria-label="Sort by"
          value={sort}
          onChange={(e) => {
            setSort(e.target.value)
            setPage(1)
          }}
        >
          {SORTS.map(([v, text]) => (
            <option key={v} value={v}>
              Sort: {text}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="btn"
          onClick={() => {
            setAscending(!ascending)
            setPage(1)
          }}
        >
          {ascending ? 'Ascending' : 'Descending'}
        </button>
        {filtered && (
          <button
            type="button"
            className="btn btn-quiet"
            onClick={() => {
              setFilters({})
              setPage(1)
            }}
          >
            Clear filters
          </button>
        )}
      </div>
      <ErrorNote message={cases.error} onRetry={cases.reload} />
      {cases.loading && <Loading />}
      {cases.data &&
        (cases.data.items.length === 0 ? (
          <Empty title={filtered ? 'No case matches these filters' : 'No cases yet'} icon="cases">
            {filtered ? (
              'Change or clear the filters.'
            ) : (
              <a className="link" href="#/new">
                Start a new investigation
              </a>
            )}
          </Empty>
        ) : (
          <>
            <CaseTable cases={cases.data.items} />
            <Pager
              page={page}
              pageSize={PAGE_SIZE}
              total={cases.data.total}
              noun="case"
              onPage={setPage}
            />
          </>
        ))}
    </section>
  )
}
