import { useContext, useState } from 'react'
import { FocusMode } from '../focus.ts'
import { GROUPS, type Section } from '../sections.ts'
import Icon from './Icon.tsx'

const KEY = 'phishtrace.nav.closed'

function stored(): string[] {
  try {
    const value: unknown = JSON.parse(window.localStorage.getItem(KEY) ?? '[]')
    return Array.isArray(value) ? value.filter((v) => typeof v === 'string') : []
  } catch {
    return []
  }
}

export default function SectionNav({
  current,
  onSelect,
  counts,
  hidden,
  onHidden,
}: {
  current: Section
  onSelect: (s: Section) => void
  counts: Partial<Record<Section, number>>
  hidden: boolean
  onHidden: (hidden: boolean) => void
}) {
  const { focus } = useContext(FocusMode)
  const active = GROUPS.find((g) => g.sections.some((s) => s === current))?.name
  const [closed, setClosed] = useState(() => new Set(stored().filter((n) => n !== active)))
  const [seen, setSeen] = useState(current)
  // A newly chosen section opens its group, however it was chosen.
  if (seen !== current) {
    setSeen(current)
    if (active && closed.has(active)) setClosed(new Set([...closed].filter((n) => n !== active)))
  }
  const toggle = (name: string) => {
    const next = new Set(closed)
    if (!next.delete(name)) next.add(name)
    setClosed(next)
    try {
      window.localStorage.setItem(KEY, JSON.stringify([...next]))
    } catch {
      // Storage can be unavailable; the choice then lasts for this page only.
    }
  }
  return (
    <>
      <select
        className={`field w-full ${focus ? '' : 'lg:hidden'}`}
        aria-label="Investigation section"
        value={current}
        onChange={(e) => {
          onSelect(e.target.value as Section)
        }}
      >
        {GROUPS.map((g) => (
          <optgroup key={g.name} label={g.name}>
            {g.sections.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
      <nav
        aria-label="Investigation sections"
        className={`sticky top-[4.5rem] hidden max-h-[calc(100vh-5rem)] space-y-1.5 overflow-y-auto p-0.5 ${focus ? '' : 'lg:block'}`}
      >
        <button
          type="button"
          className="btn btn-quiet w-full justify-start px-2"
          aria-expanded={!hidden}
          aria-label={hidden ? 'Show section navigation' : 'Hide section navigation'}
          onClick={() => {
            onHidden(!hidden)
          }}
        >
          <Icon name={hidden ? 'expand' : 'collapse'} />
          {!hidden && 'Hide sections'}
        </button>
        {hidden &&
          GROUPS.map((g) => (
            <button
              key={g.name}
              type="button"
              title={g.name}
              aria-label={`${g.name} sections`}
              className={`btn btn-quiet w-full px-2 ${g.name === active ? 'bg-raised text-accent' : ''}`}
              onClick={() => {
                onHidden(false)
              }}
            >
              <Icon name={g.icon} />
            </button>
          ))}
        {!hidden && GROUPS.map((g) => {
          const open = !closed.has(g.name)
          const id = `nav-${g.name.replace(/\W+/g, '-')}`
          return (
            <div key={g.name}>
              <button
                type="button"
                className="bg-raised hover:text-accent flex w-full cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-left text-[0.9375rem] font-semibold"
                aria-expanded={open}
                aria-controls={id}
                onClick={() => {
                  toggle(g.name)
                }}
              >
                <Icon name={g.icon} className="text-accent size-4" />
                <span className="mr-auto">{g.name}</span>
                <Icon name="chevron" className={`text-muted size-3.5 ${open ? 'rotate-90' : ''}`} />
              </button>
              <ul id={id} hidden={!open} className="border-line mt-0.5 ml-4 border-l">
                {g.sections.map((n) => (
                  <li key={n}>
                    <button
                      type="button"
                      aria-label={n}
                      aria-current={current === n}
                      className="text-muted hover:bg-raised hover:text-ink aria-[current=true]:border-accent aria-[current=true]:bg-accent/10 aria-[current=true]:text-ink -ml-px flex w-full cursor-pointer items-center justify-between gap-2 rounded-r-md border-l-[3px] border-transparent py-1 pr-2 pl-3 text-left text-[0.8125rem] aria-[current=true]:font-semibold"
                      onClick={() => {
                        onSelect(n)
                      }}
                    >
                      {n}
                      {counts[n] ? <span className="badge tabular-nums">{counts[n]}</span> : null}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )
        })}
      </nav>
    </>
  )
}
