import { PATHS, type IconName } from '../icons.ts'

export type { IconName }

export default function Icon({ name, className = '' }: { name: IconName; className?: string }) {
  const size = className.includes('size-') ? '' : 'size-4'
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      className={`shrink-0 ${size} ${className}`}
    >
      <path d={PATHS[name]} />
    </svg>
  )
}
