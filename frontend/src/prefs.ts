import { useEffect, useState } from 'react'

/** A small per-viewer preference, mirrored to a data attribute on <html>. */
function usePreference<T extends string>(key: string, attribute: string, values: [T, T]) {
  const [value, setValue] = useState<T>(() => {
    try {
      return window.localStorage.getItem(key) === values[1] ? values[1] : values[0]
    } catch {
      return values[0]
    }
  })
  useEffect(() => {
    document.documentElement.setAttribute(attribute, value)
    try {
      window.localStorage.setItem(key, value)
    } catch {
      // Storage can be unavailable; the choice then lasts for this page only.
    }
  }, [key, attribute, value])
  const toggle = () => {
    setValue(value === values[0] ? values[1] : values[0])
  }
  return [value, toggle] as const
}

export const useTheme = () =>
  usePreference<'dark' | 'light'>('phishtrace.theme', 'data-theme', ['dark', 'light'])

export const useDensity = () =>
  usePreference<'comfortable' | 'compact'>('phishtrace.density', 'data-density', [
    'comfortable',
    'compact',
  ])

/** A remembered yes or no that does not style the document. */
export function useStoredFlag(key: string, initial: boolean) {
  const read = () => {
    try {
      const found = window.localStorage.getItem(key)
      return found === null ? initial : found === '1'
    } catch {
      return initial
    }
  }
  const [state, setState] = useState(() => ({ key, value: read() }))
  if (state.key !== key) setState({ key, value: read() })
  const set = (value: boolean) => {
    setState({ key, value })
    try {
      window.localStorage.setItem(key, value ? '1' : '0')
    } catch {
      // Storage can be unavailable; the choice then lasts for this page only.
    }
  }
  return [state.value, set] as const
}
