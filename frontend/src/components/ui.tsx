import { useContext, useState, type ReactNode } from 'react'
import type { CaseStatus, Priority, Verdict } from '../api/types.ts'
import { PRIORITIES, STATUSES, VERDICTS, words, type Tone } from '../labels.ts'
import { Collapsible } from '../collapsible.ts'
import Icon, { type IconName } from './Icon.tsx'

export function Panel({
  title,
  actions,
  children,
  flush,
  className = '',
  defaultOpen = true,
}: {
  title?: string
  actions?: ReactNode
  children: ReactNode
  flush?: boolean
  className?: string
  defaultOpen?: boolean
}) {
  const collapsible = useContext(Collapsible) && Boolean(title)
  const [open, setOpen] = useState(defaultOpen)
  const shown = !collapsible || open
  return (
    <section className={`panel ${className}`} aria-label={title}>
      {title && (
        <div className={`panel-head ${shown ? '' : 'border-b-0'}`}>
          <h2 className="min-w-0">
            {collapsible ? (
              <button
                type="button"
                className="flex cursor-pointer items-center gap-2 text-left"
                aria-expanded={open}
                onClick={() => {
                  setOpen(!open)
                }}
              >
                <Icon name="chevron" className={`text-accent size-4 ${open ? 'rotate-90' : ''}`} />
                {title}
              </button>
            ) : (
              title
            )}
          </h2>
          {shown && actions}
        </div>
      )}
      <div className={flush ? '' : 'panel-body'} hidden={!shown}>
        {children}
      </div>
    </section>
  )
}

export function Badge({ tone = 'none', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`badge tone-${tone}`}>{children}</span>
}

export function VerdictBadge({ verdict, overridden }: { verdict: Verdict; overridden?: boolean }) {
  const { label, tone } = VERDICTS[verdict]
  return (
    <Badge tone={tone}>
      {label}
      {overridden && <span className="opacity-80">(analyst)</span>}
    </Badge>
  )
}

export const StatusBadge = ({ status }: { status: CaseStatus }) => (
  <Badge tone={STATUSES[status]}>{words(status)}</Badge>
)

export const PriorityBadge = ({ priority }: { priority: Priority }) => (
  <Badge tone={PRIORITIES[priority]}>{words(priority)}</Badge>
)

export function Score({ value, verdict }: { value: number; verdict: Verdict }) {
  return (
    <span className={`tone-${VERDICTS[verdict].tone} inline-flex items-center gap-2`}>
      <span className="w-7 text-right font-semibold tabular-nums">{value}</span>
      <svg viewBox="0 0 100 6" preserveAspectRatio="none" className="score-bar h-1.5 w-12" aria-hidden="true">
        <rect width="100" height="6" className="fill-line" />
        <rect width={Math.min(value, 100)} height="6" className="fill-tone" />
      </svg>
    </span>
  )
}

export function ErrorNote({ message, onRetry }: { message: string | null; onRetry?: () => void }) {
  if (!message) return null
  return (
    <div
      role="alert"
      className="tone-bad badge my-3 flex w-full items-start gap-2 px-3 py-2 text-[0.8125rem] whitespace-normal"
    >
      <Icon name="alert" className="mt-0.5 size-4" />
      <span className="min-w-0 flex-1">{message}</span>
      {onRetry && (
        <button type="button" className="cursor-pointer underline" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  )
}

export const Loading = ({ label = 'Loading…' }: { label?: string }) => (
  <p role="status" className="text-muted flex items-center gap-3 px-4 py-8">
    <span
      aria-hidden="true"
      className="border-line-strong border-t-accent size-4 animate-spin rounded-full border-2"
    />
    {label}
  </p>
)

export function Empty({
  title,
  children,
  icon = 'file',
}: {
  title: string
  children?: ReactNode
  icon?: IconName
}) {
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      <Icon name={icon} className="text-muted size-6" />
      <p className="font-medium">{title}</p>
      {children && <div className="text-muted max-w-md">{children}</div>}
    </div>
  )
}

export function Table({ head, children }: { head: ReactNode[]; children: ReactNode }) {
  return (
    <div className="table-box overflow-x-auto">
      <table className="stack w-full border-collapse">
        <thead>
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  return (
    <button
      type="button"
      className="btn btn-quiet py-0.5"
      aria-label={label}
      title={label}
      onClick={() => {
        const done = (next: 'copied' | 'failed') => {
          setState(next)
          window.setTimeout(() => {
            setState('idle')
          }, 1500)
        }
        // The clipboard is missing outside secure contexts.
        Promise.resolve()
          .then(() => navigator.clipboard.writeText(value))
          .then(
            () => {
              done('copied')
            },
            () => {
              done('failed')
            },
          )
      }}
    >
      <Icon name={state === 'copied' ? 'check' : state === 'failed' ? 'alert' : 'copy'} />
      <span role="status" className="sr-only">
        {state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : ''}
      </span>
    </button>
  )
}
