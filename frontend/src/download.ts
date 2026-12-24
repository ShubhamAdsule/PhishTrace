import { api, type ReportKind } from './api/client.ts'

export function saveBlob(blob: Blob, name: string) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = name
  link.click()
  window.setTimeout(() => {
    URL.revokeObjectURL(link.href)
  }, 1000)
}

/** Fetches a report and saves it through a temporary object URL. */
export async function downloadReport(id: number, kind: ReportKind, exact = false) {
  saveBlob(await api.report(id, kind, exact), `phishtrace-case-${String(id)}.${kind}`)
}
