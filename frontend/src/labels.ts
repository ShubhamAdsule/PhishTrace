import type { CaseStatus, Priority, Verdict } from './api/types.ts'

export type Tone = 'bad' | 'warn' | 'ok' | 'info' | 'none'

export const VERDICTS: Record<Verdict, { label: string; tone: Tone }> = {
  likely_phishing: { label: 'Likely phishing', tone: 'bad' },
  suspicious: { label: 'Suspicious', tone: 'warn' },
  low_risk: { label: 'Low risk', tone: 'info' },
  no_strong_indicators: { label: 'No strong indicators', tone: 'ok' },
  inconclusive: { label: 'Inconclusive', tone: 'none' },
  benign: { label: 'Benign', tone: 'ok' },
}

export const STATUSES: Record<CaseStatus, Tone> = {
  new: 'info',
  in_progress: 'warn',
  pending_review: 'warn',
  escalated: 'bad',
  resolved: 'ok',
  closed: 'none',
  reopened: 'warn',
}

export const PRIORITIES: Record<Priority, Tone> = {
  low: 'none',
  medium: 'info',
  high: 'warn',
  critical: 'bad',
}

const NAMES: Record<string, string> = {
  bidi_filename: 'Hidden text direction in name',
  brand_in_host: 'Brand name in host',
  dangerous_scheme: 'Unsafe link scheme',
  idn_host: 'Internationalised host',
  ip_host: 'IP address as host',
  no_tls: 'No HTTPS',
  userinfo: 'Login details in URL',
  very_long: 'Very long URL',
  text_mismatch: 'Link text differs',
  container: 'Archive or container',
  html: 'HTML',
  url: 'URL',
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  email: 'Email',
  intel: 'Threat intelligence',
  virustotal: 'VirusTotal',
  abuseipdb: 'AbuseIPDB',
  urlhaus: 'URLhaus',
  phishtank: 'PhishTank',
  rdap: 'RDAP registration',
  dns: 'DNS records',
  asn: 'IP network (ASN)',
  message_id: 'Message-ID',
  qr_link: 'QR code link',
  pdf_active_content: 'PDF active content',
  encrypted_pdf: 'Encrypted PDF',
  heavy_encoding: 'Heavily encoded',
}

export const words = (value: string) => {
  const text = value.replaceAll('_', ' ')
  if (NAMES[value]) return NAMES[value]
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export const when = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

export const CATEGORIES = [
  'unclassified',
  'credential_phishing',
  'malicious_attachment',
  'business_email_compromise',
  'qr_phishing',
  'impersonation',
  'suspicious_link',
  'spam',
  'legitimate',
]
