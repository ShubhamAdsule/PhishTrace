import { useEffect, useMemo, useRef, useState, type PointerEvent } from 'react'
import { api } from '../api/client.ts'
import type { GraphData } from '../api/types.ts'
import { saveBlob } from '../download.ts'
import { descendants, spanningTree, treeLayout, COLUMN, type Point } from '../graphLayout.ts'
import { useLoad } from '../hooks.ts'
import { PATHS, type IconName } from '../icons.ts'
import { words } from '../labels.ts'
import { Badge, Empty, ErrorNote, Loading, Panel } from './ui.tsx'

// Explicit colours so an exported SVG looks the same outside the app.
const COLORS: Record<string, string> = {
  investigation: '#53b4d6',
  message: '#5b95d6',
  email: '#9d7fd1',
  recipient: '#8b9aa8',
  domain: '#dd8452',
  url: '#c9a93f',
  ipv4: '#4fae8d',
  ipv6: '#4fae8d',
  attachment: '#e0645c',
  sha256: '#b06a66',
  md5: '#b06a66',
  sha1: '#b06a66',
  intelligence: '#d5699c',
  'related case': '#53b4d6',
}
const color = (type: string) => COLORS[type] ?? '#8b9aa8'
const ICONS: Record<string, IconName> = {
  investigation: 'search',
  message: 'mail',
  email: 'mail',
  recipient: 'mail',
  domain: 'globe',
  url: 'link',
  ipv4: 'server',
  ipv6: 'server',
  attachment: 'file',
  sha256: 'hash',
  md5: 'hash',
  sha1: 'hash',
  intelligence: 'shield',
  'related case': 'cases',
}
const short = (text: string) => (text.length > 24 ? `${text.slice(0, 23)}…` : text)
const RADIUS = 15
const EDGE = '#7c8da3'

interface View {
  x: number
  y: number
  k: number
}

function curve(a: Point, b: Point): string {
  const [from, to] = a.x <= b.x ? [a, b] : [b, a]
  // Links within one column bow to the left so they stay clear of the labels.
  const bend = from.x === to.x ? -70 : (to.x - from.x) / 2
  const end = from.x === to.x ? bend : -bend
  return `M${String(from.x)} ${String(from.y)}C${String(from.x + bend)} ${String(from.y)} ${String(to.x + end)} ${String(to.y)} ${String(to.x)} ${String(to.y)}`
}

function bounds(points: Point[]) {
  const xs = points.map((p) => p.x)
  const ys = points.map((p) => p.y)
  const left = Math.min(...xs, 0) - 40
  const top = Math.min(...ys, 0) - 40
  return { left, top, width: Math.max(...xs, 0) + 230 - left, height: Math.max(...ys, 0) + 40 - top }
}

function Canvas({ graph }: { graph: GraphData }) {
  const tree = useMemo(() => spanningTree(graph), [graph])
  const root = graph.nodes[0]?.id ?? ''
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set())
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const [selected, setSelected] = useState<string | null>(null)
  const [pointed, setPointed] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [view, setView] = useState<View | null>(null)
  const [full, setFull] = useState(false)
  const [size, setSize] = useState({ width: 900, height: 560 })
  const svg = useRef<SVGSVGElement>(null)
  const drag = useRef<{ x: number; y: number } | null>(null)

  const layout = useMemo(() => {
    const folded = new Set<string>()
    for (const id of collapsed) for (const d of descendants(tree, id)) folded.add(d)
    for (const n of graph.nodes) if (hiddenTypes.has(n.type) && !tree.get(n.id)?.length) folded.add(n.id)
    return treeLayout(tree, root, folded)
  }, [graph, tree, root, collapsed, hiddenTypes])

  const visible = graph.nodes.filter((n) => layout.has(n.id) && !hiddenTypes.has(n.type))
  const shown = new Set(visible.map((n) => n.id))
  const box = bounds(visible.map((n) => layout.get(n.id) as Point))

  const whole = Math.min(size.width / box.width, size.height / box.height)
  // The first view keeps labels between 12 and 14 pixels, even if some nodes start off screen.
  const start = (): View => {
    const k = Math.min(1.1, Math.max(0.95, whole))
    const fitsWide = box.width * k <= size.width
    const fitsTall = box.height * k <= size.height
    return {
      k,
      // Narrow screens start at the message, so its indicators are in view.
      x: fitsWide
        ? box.left + box.width / 2
        : box.left + (size.width < 600 ? COLUMN : 0) + size.width / 2 / k,
      y: fitsTall ? box.top + box.height / 2 : (layout.get(root)?.y ?? 0),
    }
  }
  const current = view ?? start()
  const width = size.width / current.k
  const height = size.height / current.k
  const zoom = (factor: number) => {
    setView({ ...current, k: Math.min(3, Math.max(0.2, current.k * factor)) })
  }
  const centre = (id: string) => {
    const p = layout.get(id)
    if (p) setView({ k: current.k, x: p.x + 80, y: p.y })
  }

  // React registers wheel listeners as passive, which would let the page scroll too.
  const zoomRef = useRef(zoom)
  useEffect(() => {
    zoomRef.current = zoom
  })
  useEffect(() => {
    const element = svg.current
    if (!element) return
    const wheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return
      event.preventDefault()
      zoomRef.current(event.deltaY < 0 ? 1.15 : 1 / 1.15)
    }
    element.addEventListener('wheel', wheel, { passive: false })
    const observer =
      typeof ResizeObserver === 'undefined'
        ? null
        : new ResizeObserver(() => {
            const { clientWidth, clientHeight } = element
            if (clientWidth && clientHeight) setSize({ width: clientWidth, height: clientHeight })
          })
    observer?.observe(element)
    return () => {
      element.removeEventListener('wheel', wheel)
      observer?.disconnect()
    }
  }, [])

  useEffect(() => {
    if (!full) return
    const escape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setFull(false)
    }
    window.addEventListener('keydown', escape)
    const overflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      window.removeEventListener('keydown', escape)
      document.body.style.overflow = overflow
    }
  }, [full])

  const move = (event: PointerEvent<SVGSVGElement>) => {
    if (!drag.current) return
    setView({
      ...current,
      x: current.x - (event.clientX - drag.current.x) / current.k,
      y: current.y - (event.clientY - drag.current.y) / current.k,
    })
    drag.current = { x: event.clientX, y: event.clientY }
  }

  const needle = query.trim().toLowerCase()
  const find = (text: string) =>
    graph.nodes.filter((n) => n.label.toLowerCase().includes(text.trim().toLowerCase()))
  const matches = needle ? find(needle) : []
  const chosen = graph.nodes.find((n) => n.id === selected)
  const links = graph.edges.filter((e) => e.source === selected || e.target === selected)
  const near = new Set(links.flatMap((e) => [e.source, e.target]))
  const byId = new Map(graph.nodes.map((n) => [n.id, n]))
  const types = [...new Set(graph.nodes.map((n) => n.type))]
  const hovered = pointed === null ? undefined : byId.get(pointed)

  const exportSvg = () => {
    if (!svg.current) return
    const copy = svg.current.cloneNode(true) as SVGSVGElement
    copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
    copy.setAttribute('color', '#222222')
    copy.setAttribute('font-family', 'sans-serif')
    // The file holds the whole graph, not just the part on screen.
    copy.setAttribute('viewBox', [box.left, box.top, box.width, box.height].join(' '))
    copy.setAttribute('width', String(box.width))
    copy.setAttribute('height', String(box.height))
    saveBlob(
      new Blob([new XMLSerializer().serializeToString(copy)], { type: 'image/svg+xml' }),
      'phishtrace-graph.svg',
    )
  }

  const button = (label: string, onClick: () => void, name?: string) => (
    <button type="button" className="btn" aria-label={name} onClick={onClick}>
      {label}
    </button>
  )

  return (
    <div
      className={
        full
          ? 'bg-paper fixed inset-0 z-50 !m-0 grid content-start items-start gap-3 overflow-auto p-3 lg:grid-cols-[minmax(0,1fr)_20rem]'
          : 'grid items-start gap-4 2xl:grid-cols-[minmax(0,1fr)_20rem]'
      }
      role={full ? 'dialog' : undefined}
      aria-label={full ? 'Evidence graph, fullscreen' : undefined}
    >
      <Panel title="Evidence graph" flush>
        <div className="border-line flex flex-wrap items-center gap-2 border-b px-4 py-2">
          <input
            type="search"
            className="field min-w-0 flex-1 basis-40"
            aria-label="Search graph"
            placeholder="Find a node"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              const first = e.target.value.trim() ? find(e.target.value)[0] : undefined
              if (first) centre(first.id)
            }}
          />
          {needle && (
            <span role="status" className="text-muted text-xs">
              {matches.length} {matches.length === 1 ? 'match' : 'matches'}
            </span>
          )}
          <div className="flex gap-1" role="group" aria-label="Zoom">
            {button('+', () => { zoom(1.25) }, 'Zoom in')}
            {button('−', () => { zoom(0.8) }, 'Zoom out')}
            {button('Fit', () => {
              setView({ k: Math.min(1.2, whole), x: box.left + box.width / 2, y: box.top + box.height / 2 })
            })}
            {button('Reset', () => {
              setView(null)
              setCollapsed(new Set())
              setHiddenTypes(new Set())
              setSelected(null)
              setQuery('')
            })}
          </div>
          {button(full ? 'Exit fullscreen' : 'Fullscreen', () => {
            setFull(!full)
            setView(null)
          })}
          {button('Export SVG', exportSvg)}
        </div>
        <div
          className="border-line flex flex-wrap gap-1.5 border-b px-4 py-2"
          role="group"
          aria-label="Node types shown"
        >
          {types.map((t) => (
            <button
              key={t}
              type="button"
              className="border-line text-muted aria-pressed:bg-raised aria-pressed:text-ink aria-pressed:border-line-strong flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs aria-[pressed=false]:line-through"
              aria-pressed={!hiddenTypes.has(t)}
              onClick={() => {
                const next = new Set(hiddenTypes)
                if (!next.delete(t)) next.add(t)
                setHiddenTypes(next)
              }}
            >
              <svg viewBox="0 0 8 8" className="size-2.5" aria-hidden="true">
                <circle cx="4" cy="4" r="4" fill={color(t)} />
              </svg>
              {words(t)}
              <span className="tabular-nums">{graph.nodes.filter((n) => n.type === t).length}</span>
            </button>
          ))}
        </div>
        <div className="relative">
          <svg
            ref={svg}
            viewBox={[current.x - width / 2, current.y - height / 2, width, height].join(' ')}
            className={`${full ? 'h-[calc(100vh-15rem)] min-h-80' : 'h-[26rem] sm:h-[36rem]'} w-full cursor-grab touch-none select-none active:cursor-grabbing`}
            role="group"
            aria-label={`Evidence graph with ${String(visible.length)} nodes`}
            onPointerDown={(e) => {
              drag.current = { x: e.clientX, y: e.clientY }
            }}
            onPointerMove={move}
            onPointerUp={() => {
              drag.current = null
            }}
            onPointerLeave={() => {
              drag.current = null
            }}
          >
            {graph.edges.map((e, i) => {
              const a = layout.get(e.source)
              const b = layout.get(e.target)
              if (!a || !b || !shown.has(e.source) || !shown.has(e.target)) return null
              const active = e.source === selected || e.target === selected
              return (
                <path
                  key={i}
                  d={curve(a, b)}
                  fill="none"
                  stroke={active ? '#2f9fc7' : EDGE}
                  strokeOpacity={active ? 1 : selected ? 0.2 : 0.85}
                  strokeWidth={active ? 2.75 : 1.5}
                  strokeDasharray={
                    e.kind === 'inferred' ? '8 5' : e.kind === 'enriched' ? '2 4' : undefined
                  }
                />
              )
            })}
            {visible.map((n) => {
              const p = layout.get(n.id) as Point
              const matched = matches.includes(n)
              const faded = needle
                ? !matched
                : selected !== null && n.id !== selected && !near.has(n.id)
              const choose = () => {
                setSelected(n.id)
              }
              return (
                <g
                  key={n.id}
                  transform={`translate(${String(p.x)} ${String(p.y)})`}
                  opacity={faded ? 0.3 : 1}
                  role="button"
                  tabIndex={0}
                  aria-label={`${words(n.type)}: ${n.label}`}
                  aria-pressed={n.id === selected}
                  className="cursor-pointer"
                  onPointerDown={(e) => {
                    e.stopPropagation()
                  }}
                  onPointerEnter={() => {
                    setPointed(n.id)
                  }}
                  onPointerLeave={() => {
                    setPointed(null)
                  }}
                  onFocus={() => {
                    setPointed(n.id)
                    const off =
                      Math.abs(p.x - current.x) > width / 2 - 40 ||
                      Math.abs(p.y - current.y) > height / 2 - 30
                    if (off) centre(n.id)
                  }}
                  onBlur={() => {
                    setPointed(null)
                  }}
                  onClick={choose}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      choose()
                    }
                  }}
                >
                  <circle
                    r={RADIUS}
                    fill={color(n.type)}
                    stroke={n.id === selected || matched ? 'currentColor' : 'none'}
                    strokeWidth="3"
                  />
                  <path
                    d={PATHS[ICONS[n.type] ?? 'file']}
                    transform="translate(-9 -9) scale(0.75)"
                    fill="none"
                    stroke="#06141b"
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                  <text x={RADIUS + 7} y="-3" stroke="var(--color-surface)" strokeWidth="4" paintOrder="stroke" fontSize="13" fontWeight="600" fill="currentColor">
                    {short(n.label)}
                  </text>
                  <text
                    x={RADIUS + 7}
                    y="12"
                    fontSize="11"
                    fill={EDGE}
                    stroke="var(--color-surface)"
                    strokeWidth="4"
                    paintOrder="stroke"
                  >
                    {words(n.type)}
                    {collapsed.has(n.id) ? ', branch collapsed' : ''}
                  </text>
                </g>
              )
            })}
          </svg>
          {hovered && (
            <p
              role="tooltip"
              className="bg-surface border-line-strong pointer-events-none absolute inset-x-2 bottom-2 rounded-md border px-3 py-1.5"
            >
              <span className="text-muted text-xs">{words(hovered.type)} </span>
              <span className="evidence">{hovered.label}</span>
            </p>
          )}
        </div>
        <p className="border-line text-muted border-t px-4 py-2 text-xs">
          Solid lines were read from the message, dotted lines come from providers, dashed lines are
          shared with other cases. Drag to pan; hold Ctrl and scroll to zoom.
          {graph.truncated && ' The graph is limited to 200 nodes; some evidence is not drawn.'}
        </p>
      </Panel>
      <div className="min-w-0 space-y-4">
        <Panel title="Selected node">
          {!chosen ? (
            <p className="text-muted">Select a node in the graph or the list to see its evidence.</p>
          ) : (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-1.5">
                <Badge>{words(chosen.type)}</Badge>
                <Badge tone={chosen.kind === 'observed' ? 'info' : 'warn'}>
                  {words(chosen.kind)}
                </Badge>
              </div>
              <p className="evidence">{chosen.label}</p>
              <ul className="text-muted text-xs">
                {chosen.detail.filter(Boolean).map((d, i) => (
                  <li key={i} className="[overflow-wrap:anywhere]">
                    {d}
                  </li>
                ))}
              </ul>
              <ul className="space-y-1">
                {links.map((e, i) => {
                  const other = byId.get(e.source === selected ? e.target : e.source)
                  return (
                    other && (
                      <li key={i}>
                        <button
                          type="button"
                          className="link cursor-pointer text-left text-xs [overflow-wrap:anywhere]"
                          onClick={() => {
                            setSelected(other.id)
                          }}
                        >
                          {e.label}: {other.label}
                        </button>
                      </li>
                    )
                  )
                })}
              </ul>
              <div className="flex flex-wrap gap-2">
                {(tree.get(chosen.id)?.length ?? 0) > 0 && chosen.id !== root && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      const next = new Set(collapsed)
                      if (!next.delete(chosen.id)) next.add(chosen.id)
                      setCollapsed(next)
                    }}
                  >
                    {collapsed.has(chosen.id) ? 'Expand branch' : 'Collapse branch'}
                  </button>
                )}
                {chosen.type === 'related case' && chosen.case_id !== null && (
                  <a className="btn" href={`#/cases/${String(chosen.case_id)}`}>
                    Open case {chosen.case_id}
                  </a>
                )}
              </div>
            </div>
          )}
        </Panel>
        <Panel title="All nodes as a list" flush defaultOpen={false}>
          <ul className="divide-line max-h-96 divide-y overflow-auto">
            {(needle ? matches : graph.nodes).map((n) => (
              <li key={n.id}>
                <button
                  type="button"
                  className="hover:bg-raised aria-pressed:bg-raised w-full cursor-pointer px-4 py-2 text-left"
                  aria-pressed={n.id === selected}
                  onClick={() => {
                    setSelected(n.id)
                  }}
                >
                  <span className="text-muted block text-xs">{words(n.type)}</span>
                  <span className="evidence">{n.label}</span>
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </div>
  )
}

export default function Graph({ caseId }: { caseId: number }) {
  const found = useLoad(`graph/${String(caseId)}`, () => api.graph(caseId))
  if (found.error) return <ErrorNote message={found.error} onRetry={found.reload} />
  if (!found.data) return <Loading label="Building graph…" />
  if (found.data.nodes.length === 0) return <Empty title="Nothing to draw" />
  return <Canvas graph={found.data} />
}
