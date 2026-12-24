import { useEffect, useRef, type ReactNode } from 'react'

export default function ConfirmDialog({
  title,
  confirm,
  children,
  onClose,
  onConfirm,
}: {
  title: string
  confirm: string
  children: ReactNode
  onClose: () => void
  onConfirm: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    ref.current?.showModal()
  }, [])
  return (
    <dialog
      ref={ref}
      onClose={onClose}
      className="panel text-ink m-auto max-h-[90dvh] w-[min(34rem,92vw)] overflow-auto p-5 backdrop:bg-black/70"
      aria-label={title}
    >
      <h2>{title}</h2>
      <div className="text-muted my-3 text-sm">{children}</div>
      <div className="flex justify-end gap-2">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" onClick={onConfirm}>
          {confirm}
        </button>
      </div>
    </dialog>
  )
}
