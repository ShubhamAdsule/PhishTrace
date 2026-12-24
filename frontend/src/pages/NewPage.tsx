import Intake from '../components/Intake.tsx'

export default function NewPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div>
        <h2 className="text-2xl">Check a suspicious email</h2>
        <p className="text-muted mt-1">
          Upload it to get a verdict, the findings behind it and what to do next. It is analyzed on
          this computer and nothing in it is opened or run.
        </p>
      </div>
      <Intake />
    </div>
  )
}
