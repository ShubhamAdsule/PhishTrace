export default function Pager({
  page,
  pageSize,
  total,
  noun,
  onPage,
}: {
  page: number
  pageSize: number
  total: number
  noun: string
  onPage: (page: number) => void
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <nav
      aria-label="Pagination"
      className="border-line flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2"
    >
      <p className="text-muted text-xs" aria-live="polite">
        {total} {total === 1 ? noun : `${noun}s`}, page {page} of {pages}
      </p>
      <div className="flex gap-2">
        <button
          type="button"
          className="btn"
          disabled={page <= 1}
          onClick={() => {
            onPage(page - 1)
          }}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn"
          disabled={page >= pages}
          onClick={() => {
            onPage(page + 1)
          }}
        >
          Next
        </button>
      </div>
    </nav>
  )
}
