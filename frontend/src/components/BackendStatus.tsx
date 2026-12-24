import { useEffect, useState } from 'react'
import { checkHealth, type HealthResult } from '../api/health.ts'

const POLL_INTERVAL_MS = 10_000

type Status = HealthResult | { state: 'checking' }

function describe(status: Status): { label: string; detail: string; dot: string } {
  switch (status.state) {
    case 'checking':
      return { label: 'Checking', detail: 'Contacting the local API.', dot: 'bg-muted' }
    case 'connected':
      return { label: 'Connected', detail: `API version ${status.version}`, dot: 'bg-ok' }
    case 'unavailable':
      return {
        label: 'Unavailable',
        detail: 'The local API is not responding. Start it with scripts\\dev.ps1.',
        dot: 'bg-warn',
      }
    case 'failed':
      return {
        label: 'Failed',
        detail: `The API answered, but the health check failed: ${status.reason}.`,
        dot: 'bg-bad',
      }
  }
}

export default function BackendStatus() {
  const [status, setStatus] = useState<Status>({ state: 'checking' })

  useEffect(() => {
    let active = true
    let timer: number | undefined

    // Each check schedules the next, so slow checks never overlap.
    async function poll() {
      const result = await checkHealth()
      if (!active) return
      setStatus(result)
      timer = window.setTimeout(() => void poll(), POLL_INTERVAL_MS)
    }

    void poll()
    return () => {
      active = false
      window.clearTimeout(timer)
    }
  }, [])

  const { label, detail, dot } = describe(status)
  const problem = status.state === 'unavailable' || status.state === 'failed'

  return (
    <section aria-labelledby="backend-status" className="relative text-xs">
      <h2 id="backend-status" className="sr-only">
        Backend
      </h2>
      <div role="status" title={detail}>
        <p className="border-line flex items-center gap-2 rounded-md border px-2.5 py-1.5 font-medium">
          <span aria-hidden="true" className={`size-2 rounded-full ${dot}`} />
          {label}
        </p>
        <p
          className={
            problem
              ? 'bg-raised border-line-strong absolute top-full right-0 z-20 mt-2 w-64 rounded-md border p-3 shadow-lg'
              : 'sr-only'
          }
        >
          {detail}
        </p>
      </div>
    </section>
  )
}
