export const MAX_BYTES = 25 * 1024 * 1024
export const MAX_QUEUE = 10

/** Quick checks for feedback. The backend enforces the real limits. */
export function problemWith(file: { name: string; size: number }): string | null {
  if (!/\.(eml|msg)$/i.test(file.name)) return 'Only .eml and .msg files are supported.'
  if (file.size === 0) return 'That file is empty.'
  if (file.size > MAX_BYTES) return 'That file is larger than the 25 MB limit.'
  return null
}
