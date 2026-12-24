import type { Stats } from '../api/types.ts'

const DAY = 86_400_000
const iso = (time: number) => new Date(time).toISOString().slice(0, 10)

/** Every day in the window, including those with no new case (UTC). */
export function fillDays(days: Stats['by_day'], range: number | null, now = Date.now()) {
  const counts = new Map(days.map((d) => [d.day, d.count]))
  const end = Date.parse(iso(now))
  const first = Date.parse(days[0]?.day ?? iso(now))
  const length = range ?? Math.min(60, Math.max(14, Math.round((end - first) / DAY) + 1))
  return Array.from({ length }, (_, i) => {
    const day = iso(end - (length - 1 - i) * DAY)
    return { day, count: counts.get(day) ?? 0 }
  })
}
