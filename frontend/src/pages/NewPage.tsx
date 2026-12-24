import Intake from '../components/Intake.tsx'
import { Panel } from '../components/ui.tsx'

const STEPS = [
  ['Read', 'Headers, body, links and attachments are parsed as inert data.'],
  ['Score', 'Each point is tied to a rule and the evidence behind it.'],
  ['Decide', 'You review, add notes, override if needed and export a report.'],
]

export default function NewPage() {
  return (
    <div className="space-y-4">
      <Intake />
      <Panel title="What happens to the message">
        <ol className="grid gap-4 md:grid-cols-3">
          {STEPS.map(([name, text], i) => (
            <li key={name} className="flex gap-3">
              <span className="text-accent font-mono">{i + 1}</span>
              <p>
                <span className="font-medium">{name}.</span> <span className="text-muted">{text}</span>
              </p>
            </li>
          ))}
        </ol>
      </Panel>
    </div>
  )
}
