import type { CaseDetail, ProviderName } from '../api/types.ts'
import { when, words } from '../labels.ts'
import { outcome } from '../outcome.ts'
import { Badge, Empty, Panel, Table } from './ui.tsx'

const PROVIDERS: ProviderName[] = [
  'virustotal',
  'abuseipdb',
  'urlhaus',
  'phishtank',
  'rdap',
  'dns',
  'asn',
]

export default function Intel({ data, onLookUp }: { data: CaseDetail; onLookUp: () => void }) {
  if (data.enrichments.length === 0) {
    return (
      <Panel title="Threat intelligence">
        <Empty title="No lookups have been run" icon="shield">
          <p className="mb-3">Choose an indicator and confirm what will be sent.</p>
          <button type="button" className="btn" onClick={onLookUp}>
            Go to indicators
          </button>
        </Empty>
      </Panel>
    )
  }
  const values = new Map(data.analysis.iocs.map((i) => [i.id, i.defanged]))
  return (
    <div className="space-y-4">
      {PROVIDERS.map((provider) => {
        const results = data.enrichments.filter((e) => e.provider === provider)
        if (results.length === 0) return null
        return (
          <Panel key={provider} title={words(provider)} flush>
            <Table head={['Indicator', 'Result', 'Summary', 'Checked']}>
              {results.map((r) => (
                <tr key={r.ioc_id}>
                  <td data-label="Indicator" className="evidence max-w-md">
                    <span>{values.get(r.ioc_id) ?? r.ioc_id}</span>
                  </td>
                  <td data-label="Result">
                    <Badge tone={outcome(r).tone}>{outcome(r).label}</Badge>
                  </td>
                  <td data-label="Summary">
                    <span>{r.summary}</span>
                  </td>
                  <td data-label="Checked" className="text-muted text-xs">
                    <span>{when(r.fetched_at)}</span>
                  </td>
                </tr>
              ))}
            </Table>
          </Panel>
        )
      })}
      <p className="text-muted text-xs">
        No detections or not listed does not show that an indicator is safe.
      </p>
    </div>
  )
}
