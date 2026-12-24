import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'

export interface Loaded<T> {
  data: T | null
  error: string | null
  loading: boolean
  reload: () => void
  set: (value: T) => void
}

const message = (error: unknown) => (error instanceof Error ? error.message : 'Something failed.')

/** Loads data when `key` changes. Stale responses are ignored. */
export function useLoad<T>(key: string, load: () => Promise<T>): Loaded<T> {
  const [state, setState] = useState<{ key: string; data: T | null; error: string | null }>({
    key: '',
    data: null,
    error: null,
  })
  const [version, setVersion] = useState(0)

  const loader = useRef(load)
  useEffect(() => {
    loader.current = load
  })

  useEffect(() => {
    let active = true
    loader.current().then(
      (data) => {
        if (active) setState({ key, data, error: null })
      },
      (error: unknown) => {
        if (active) setState({ key, data: null, error: message(error) })
      },
    )
    return () => {
      active = false
    }
  }, [key, version])

  const reload = useCallback(() => {
    setVersion((v) => v + 1)
  }, [])
  const set = useCallback(
    (data: T) => {
      setState({ key, data, error: null })
    },
    [key],
  )
  const current = state.key === key
  return {
    data: current ? state.data : null,
    error: current ? state.error : null,
    loading: !current,
    reload,
    set,
  }
}

/** Runs one user action at a time and keeps its error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const run = useCallback(async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (failure) {
      setError(message(failure))
    } finally {
      setBusy(false)
    }
  }, [])
  return { busy, error, run }
}

const subscribe = (onChange: () => void) => {
  window.addEventListener('hashchange', onChange)
  return () => {
    window.removeEventListener('hashchange', onChange)
  }
}

export function useRoute(): string[] {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash)
  return hash.replace(/^#\/?/, '').split('/').filter(Boolean)
}
