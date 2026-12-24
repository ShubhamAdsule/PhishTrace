import type {
  CaseDetail,
  CasePage,
  CaseSummary,
  GraphData,
  Insights,
  IocPage,
  ProviderName,
  Sample,
  Settings,
  Stats,
} from './types.ts'

export class ApiError extends Error {}

async function send(path: string, init?: RequestInit): Promise<Response> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, init)
  } catch {
    throw new ApiError('The local API is not responding. Check that the backend is running.')
  }
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => null)
    const detail =
      typeof body === 'object' && body !== null && 'detail' in body ? body.detail : null
    throw new ApiError(
      typeof detail === 'string' ? detail : `The request failed (HTTP ${String(response.status)}).`,
    )
  }
  return response
}

/**
 * Responses come from our own same-origin API, typed by Pydantic. Only the top-level shape
 * is checked here; see CLAUDE.md.
 */
async function json<T>(path: string, keys: string[], init?: RequestInit): Promise<T> {
  const body: unknown = await (await send(path, init)).json().catch(() => null)
  const items: unknown[] = Array.isArray(body) ? body : [body]
  const valid = items.every(
    (item) => typeof item === 'object' && item !== null && keys.every((key) => key in item),
  )
  if (!valid) throw new ApiError('The API returned an unexpected response.')
  return body as T
}

const body = (method: string, value: unknown): RequestInit => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(value),
})

const detail = (path: string, init?: RequestInit) =>
  json<CaseDetail>(path, ['id', 'analysis', 'assessment'], init)

const at = (id: number) => `/cases/${String(id)}`

export interface CaseChange {
  status?: string
  priority?: string
  tags?: string[]
  assignee?: string
  category?: string
  checklist?: string[]
}

export type ReportKind = 'pdf' | 'json' | 'csv'

export const api = {
  cases: (params = new URLSearchParams()) =>
    json<CasePage>(`/cases?${params.toString()}`, ['items', 'total']),
  stats: (params: URLSearchParams) =>
    json<Stats>(`/stats?${params.toString()}`, ['total', 'verdicts']),
  case: (id: number) => detail(at(id)),
  upload: (file: File) =>
    detail('/cases', {
      method: 'POST',
      headers: {
        'Content-Type': 'message/rfc822',
        'X-Filename': encodeURIComponent(file.name),
      },
      body: file,
    }),
  samples: () => json<Sample[]>('/samples', ['name', 'title']),
  loadSample: (name: string) => detail(`/samples/${encodeURIComponent(name)}`, { method: 'POST' }),
  update: (id: number, change: CaseChange) => detail(at(id), body('PATCH', change)),
  addNote: (id: number, text: string) => detail(`${at(id)}/notes`, body('POST', { text })),
  override: (id: number, verdict: string | null, reason: string) =>
    detail(`${at(id)}/override`, body('PUT', { verdict, reason })),
  remove: (id: number, reason: string) =>
    json<{ deleted: boolean }>(
      `${at(id)}/delete`,
      ['deleted'],
      body('POST', { reason, confirm: true }),
    ),
  reassess: (id: number) => detail(`${at(id)}/reassess`, body('POST', { confirm: true })),
  graph: (id: number) => json<GraphData>(`${at(id)}/graph`, ['nodes', 'edges']),
  insights: (id: number) => json<Insights>(`${at(id)}/insights`, ['techniques', 'playbooks']),
  enrich: (id: number, iocId: string, providers: ProviderName[], force = false) =>
    detail(
      `${at(id)}/enrich`,
      body('POST', { ioc_id: iocId, providers, confirm: true, force }),
    ),
  enrichBulk: (id: number, iocIds: string[], providers: ProviderName[], force = false) =>
    detail(
      `${at(id)}/enrich-bulk`,
      body('POST', { ioc_ids: iocIds, providers, confirm: true, force }),
    ),
  integrity: (id: number) =>
    json<{ verified: boolean }>(`${at(id)}/integrity`, ['verified'], { method: 'POST' }),
  report: async (id: number, kind: ReportKind, exact = false) =>
    (await send(`${at(id)}/reports/${kind}?exact=${String(exact)}`, { method: 'POST' })).blob(),
  splunk: (id: number) =>
    json<{ status: string }>(`${at(id)}/splunk`, ['status'], body('POST', { confirm: true })),
  iocs: (params: URLSearchParams) => json<IocPage>(`/iocs?${params.toString()}`, ['items']),
  settings: () => json<Settings>('/settings', ['providers', 'analyst_name']),
  saveSettings: (analyst_name: string, disabled_providers: ProviderName[]) =>
    json<Settings>(
      '/settings',
      ['providers'],
      body('PUT', { analyst_name, disabled_providers }),
    ),
  testProvider: (name: ProviderName) =>
    json<{ status: string; summary: string }>(
      `/providers/${name}/test`,
      ['status'],
      body('POST', { confirm: true }),
    ),
  testSplunk: () =>
    json<{ status: string; summary: string }>(
      '/splunk/test',
      ['status'],
      body('POST', { confirm: true }),
    ),
  retention: () => json<CaseSummary[]>('/retention', ['id']),
  saveRetention: (days: number) =>
    json<CaseSummary[]>('/retention', ['id'], body('PUT', { days })),
  audit: () =>
    json<{ at: string; actor: string; event: string; detail: string }[]>('/audit', ['at', 'event']),
}
