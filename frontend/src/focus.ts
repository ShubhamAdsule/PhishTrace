import { createContext } from 'react'

/** Focus Mode hides both sidebars while one investigation is open. */
export const FocusMode = createContext<{ focus: boolean; setFocus: (on: boolean) => void }>({
  focus: false,
  setFocus: () => undefined,
})
