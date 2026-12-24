import type { CaseDetail } from '../api/types.ts'

const REASONS: Record<string, string> = {
  executable: 'a program or script',
  risky_archive_member: 'an archive listing a program, script or web page',
  macro_enabled: 'a document that can carry macros',
  html_content: 'HTML or SVG that can run script',
}

/** Shown whatever the total score: opening such a file can run code. */
export default function ExecutableWarning({ data }: { data: CaseDetail }) {
  const risky = data.analysis.attachments.flatMap((a) => {
    const why = a.flags.flatMap((f) => REASONS[f] ?? [])
    return why.length ? [{ key: a.sha256 + a.filename, name: a.filename, why: why.join('; ') }] : []
  })
  if (risky.length === 0) return null
  return (
    <div role="alert" className="panel tone-bad border-tone flex flex-wrap items-baseline gap-x-4 px-4 py-2">
      <p className="text-tone font-semibold">
        Potentially executable attachment. Do not open it, whatever the risk score.
      </p>
      <ul>
        {risky.map((a) => (
          <li key={a.key}>
            <span className="evidence">{a.name}</span>
            <span className="text-muted text-xs"> is {a.why}.</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
