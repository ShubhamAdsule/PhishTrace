// Mirrors backend/phishtrace/models.py and the response models in api/cases.py.

export type Verdict =
  | 'likely_phishing'
  | 'suspicious'
  | 'low_risk'
  | 'no_strong_indicators'
  | 'inconclusive'
  | 'benign'
export type CaseStatus =
  | 'new'
  | 'in_progress'
  | 'pending_review'
  | 'escalated'
  | 'resolved'
  | 'closed'
  | 'reopened'
export type Priority = 'low' | 'medium' | 'high' | 'critical'
export type ProviderName =
  | 'virustotal'
  | 'abuseipdb'
  | 'urlhaus'
  | 'phishtank'
  | 'rdap'
  | 'dns'
  | 'asn'

export interface CaseSummary {
  id: number
  title: string
  sender: string
  status: CaseStatus
  priority: Priority
  tags: string[]
  score: number
  verdict: Verdict
  overridden: boolean
  assignee: string
  category: string
  confidence: string | null
  coverage: number | null
  created_at: string
  updated_at: string
}

export interface Address {
  name: string
  address: string
  domain: string
}

export interface Ioc {
  id: string
  type: string
  value: string
  defanged: string
  sources: string[]
  public: boolean
}

export interface Enrichment {
  ioc_id: string
  provider: ProviderName
  status:
    | 'completed'
    | 'unknown'
    | 'unavailable'
    | 'failed'
    | 'rate_limited'
    | 'missing_credentials'
  assessment:
    | 'malicious'
    | 'suspicious'
    | 'no_detections'
    | 'not_listed'
    | 'information'
    | null
  summary: string
  fetched_at: string
}

export interface Analysis {
  parse_status: 'completed' | 'partial'
  warnings: string[]
  sha256: string
  size: number
  metadata: {
    subject: string
    date: string | null
    message_id: string | null
    sender: Address | null
    reply_to: Address[]
    return_path: Address | null
    to: Address[]
    cc: Address[]
  }
  headers: { name: string; value: string }[]
  hops: {
    order: number
    from_host: string | null
    from_ip: string | null
    by_host: string | null
    protocol: string | null
    timestamp: string | null
    delay_seconds: number | null
    raw: string
    warnings: string[]
  }[]
  auth_results: {
    method: string
    result: string
    reported_by: string
    source_header: string
    detail: string
  }[]
  auth_summary: {
    method: 'spf' | 'dkim' | 'dmarc'
    status: 'reported' | 'conflicting' | 'unknown'
    results: string[]
  }[]
  body_text: string
  html_source: string
  urls: {
    url: string
    defanged: string
    host: string
    source: string
    link_text: string | null
    flags: string[]
  }[]
  attachments: {
    filename: string
    declared_type: string
    detected_type: string
    size: number
    md5: string
    sha1: string
    sha256: string
    flags: string[]
    archive_entries: { name: string; size: number; encrypted: boolean; risky: boolean }[]
    metadata: Record<string, string>
    extracted_urls: string[]
    notes: string[]
  }[]
  iocs: Ioc[]
}

export interface CaseDetail extends CaseSummary {
  filename: string
  duplicate: boolean
  analysis: Analysis
  assessment: {
    rule_version: string
    total: number
    verdict: Verdict
    confidence: 'low' | 'medium' | 'high'
    items: {
      rule_id: string
      title: string
      category: string
      points: number
      rule_points: number
      evidence: string[]
      description: string
      severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
      source: string
      next_step: string
      adjustment: string
    }[]
    gaps: string[]
    coverage: number | null
    coverage_areas: {
      name: string
      state: 'assessed' | 'not_applicable' | 'missing'
      detail: string
    }[]
    confidence_reasons: string[]
  }
  override: { verdict: Verdict; reason: string; analyst: string; created_at: string } | null
  enrichments: Enrichment[]
  enrichment_coverage: {
    eligible: number
    completed: number
    failed: number
    unavailable: number
    pending: number
    percent: number | null
  }
  notes: { id: number; author: string; text: string; created_at: string }[]
  timeline: { id: number; at: string; actor: string; event: string; detail: string }[]
  related: {
    id: number
    title: string
    verdict: Verdict
    status: CaseStatus
    created_at: string
    shared: string[]
  }[]
  history: { at: string; rule_version: string; score: number; verdict: Verdict }[]
  checklist: string[]
}

export interface CasePage {
  items: CaseSummary[]
  total: number
  page: number
  page_size: number
}

export interface Stats {
  total: number
  verdicts: Partial<Record<Verdict, number>>
  statuses: Partial<Record<CaseStatus, number>>
  priorities: Partial<Record<Priority, number>>
  by_day: { day: string; count: number }[]
  top_indicators: { type: string; value: string; count: number }[]
  recent: CaseSummary[]
}

export interface GraphData {
  nodes: {
    id: string
    type: string
    label: string
    kind: 'observed' | 'enriched' | 'inferred'
    detail: string[]
    case_id: number | null
    ioc_id: string | null
  }[]
  edges: { source: string; target: string; label: string; kind: string }[]
  truncated: boolean
}

export interface Playbook {
  id: string
  name: string
  objective: string
  evidence: string[]
  indicators: string[]
  steps: { id: string; text: string }[]
  containment: string[]
  escalation: string[]
  documentation: string[]
}

export interface Insights {
  techniques: {
    id: string
    name: string
    tactic: string
    confidence: string
    justification: string
    evidence: string[]
    reference: string
  }[]
  suggested_playbooks: string[]
  playbooks: Playbook[]
  splunk_preview: Record<string, unknown>
}

export interface IocRow extends Omit<Ioc, 'sources'> {
  sources: string[]
  count: number
  first_seen: string
  last_seen: string
  originals: string[]
  cases: { id: number; title: string; verdict: Verdict }[]
  enrichments: Record<string, string | null>[]
}

export interface IocPage {
  items: IocRow[]
  total: number
  page: number
  page_size: number
}

export interface Settings {
  analyst_name: string
  providers: {
    name: ProviderName
    configured: boolean
    enabled: boolean
    destination: string
    types: string[]
  }[]
  data_dir: string
  limits: Record<string, number>
  rule_version: string
  rule_points: Record<string, number>
  category_caps: Record<string, number>
  retention_days: number
  splunk_configured: boolean
  splunk_endpoint: string
}

export interface Sample {
  name: string
  title: string
}
