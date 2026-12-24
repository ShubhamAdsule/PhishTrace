import { useEffect, useState, type ReactNode } from 'react'
import BackendStatus from './components/BackendStatus.tsx'
import Icon, { type IconName } from './components/Icon.tsx'
import { useRoute } from './hooks.ts'
import { FocusMode } from './focus.ts'
import { useDensity, useStoredFlag, useTheme } from './prefs.ts'
import CasePage from './pages/CasePage.tsx'
import CasesPage from './pages/CasesPage.tsx'
import DashboardPage from './pages/DashboardPage.tsx'
import IocsPage from './pages/IocsPage.tsx'
import NewPage from './pages/NewPage.tsx'
import SettingsPage from './pages/SettingsPage.tsx'

const NAV: { path: string; label: string; short: string; icon: IconName }[] = [
  { path: '', label: 'Analyze email', short: 'Analyze', icon: 'upload' },
  { path: 'cases', label: 'Cases', short: 'Cases', icon: 'cases' },
  { path: 'iocs', label: 'IOC explorer', short: 'IOCs', icon: 'iocs' },
  {
    path: 'dashboard',
    label: 'Dashboard',
    short: 'Dashboard',
    icon: 'dashboard',
  },
  { path: 'settings', label: 'Settings', short: 'Settings', icon: 'settings' },
]

/** Cases keep their own choice, collapsed until the reader expands it there. */
function useCollapsed(inCase: boolean) {
  const [general, setGeneral] = useStoredFlag('phishtrace.sidebar-collapsed', false)
  const [forCases, setForCases] = useStoredFlag('phishtrace.sidebar-collapsed.case', true)
  return inCase ? ([forCases, setForCases] as const) : ([general, setGeneral] as const)
}

function Sidebar({ section, inCase }: { section: string; inCase: boolean }) {
  const [collapsed, setCollapsed] = useCollapsed(inCase)
  const hide = collapsed ? 'sr-only' : 'lg:not-sr-only sr-only'
  return (
    <div
      className={`bg-rail border-line sticky top-0 hidden h-dvh shrink-0 flex-col gap-5 border-r p-3 transition-[width] md:flex ${
        collapsed ? 'w-16' : 'w-16 lg:w-60'
      }`}
    >
      <a href="#/" className="flex h-9 items-center gap-2.5 rounded-md px-2">
        <Icon name="brand" className="text-accent size-6" />
        <span className={`${hide} text-base font-semibold tracking-tight`}>PhishTrace</span>
      </a>
      <nav aria-label="Main" className="flex flex-col gap-1">
        {NAV.map((item) => (
          <a
            key={item.path}
            href={`#/${item.path}`}
            title={item.label}
            aria-current={section === item.path ? 'page' : undefined}
            className="text-muted hover:bg-raised hover:text-ink aria-[current=page]:bg-raised aria-[current=page]:text-ink aria-[current=page]:before:bg-accent relative flex h-9 items-center gap-3 rounded-md px-2.5 transition-colors aria-[current=page]:font-medium aria-[current=page]:before:absolute aria-[current=page]:before:inset-y-1.5 aria-[current=page]:before:-left-3 aria-[current=page]:before:w-0.5"
          >
            <Icon name={item.icon} className="size-[1.125rem]" />
            <span className={hide}>{item.label}</span>
          </a>
        ))}
      </nav>
      <button
        type="button"
        className="btn btn-quiet mt-auto hidden justify-start px-2.5 lg:inline-flex"
        aria-expanded={!collapsed}
        aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        onClick={() => {
          setCollapsed(!collapsed)
        }}
      >
        <Icon name={collapsed ? 'expand' : 'collapse'} className="size-[1.125rem]" />
        {!collapsed && <span>Collapse</span>}
      </button>
    </div>
  )
}

function TabBar({ section }: { section: string }) {
  return (
    <nav
      aria-label="Main mobile"
      className="bg-rail border-line fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t pb-[env(safe-area-inset-bottom)] md:hidden"
    >
      {NAV.map((item) => (
        <a
          key={item.path}
          href={`#/${item.path}`}
          aria-label={item.label}
          aria-current={section === item.path ? 'page' : undefined}
          className="text-muted aria-[current=page]:text-accent flex flex-col items-center gap-1 py-2 text-[0.6875rem]"
        >
          <Icon name={item.icon} className="size-5" />
          {item.short}
        </a>
      ))}
    </nav>
  )
}

function HeaderTools() {
  const [theme, toggleTheme] = useTheme()
  const [density, toggleDensity] = useDensity()
  const [query, setQuery] = useState('')
  const other = theme === 'dark' ? 'light' : 'dark'
  return (
    <>
      <form
        role="search"
        className="field focus-within:border-accent hidden w-64 items-center gap-2 lg:flex"
        onSubmit={(e) => {
          e.preventDefault()
          const params = new URLSearchParams({ q: query })
          window.location.hash = `#/search/${params.toString()}`
        }}
      >
        <Icon name="search" className="text-muted" />
        <input
          type="search"
          className="w-full min-w-0 bg-transparent"
          aria-label="Search all cases"
          placeholder="Search all cases"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
          }}
        />
      </form>
      <button
        type="button"
        className="btn btn-quiet hidden sm:inline-flex"
        aria-label="Compact density"
        aria-pressed={density === 'compact'}
        title="Compact density"
        onClick={toggleDensity}
      >
        <Icon name="density" />
      </button>
      <button
        type="button"
        className="btn btn-quiet"
        aria-label={`Use ${other} theme`}
        title={`Use ${other} theme`}
        onClick={toggleTheme}
      >
        <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
      </button>
    </>
  )
}

export default function App() {
  const [section = '', id, extra] = useRoute()

  const inCase = section === 'cases' && Boolean(id)
  const [focusedCase, setFocusedCase] = useState<string | null>(null)
  const focus = inCase && focusedCase === id
  const setFocus = (on: boolean) => {
    setFocusedCase(on ? (id ?? null) : null)
  }
  useEffect(() => {
    if (!focus) return
    const escape = (event: KeyboardEvent) => {
      // An open dialog or fullscreen graph takes Escape first.
      if (event.key === 'Escape' && !document.querySelector('dialog[open], [role="dialog"]'))
        setFocusedCase(null)
    }
    window.addEventListener('keydown', escape, true)
    return () => {
      window.removeEventListener('keydown', escape, true)
    }
  }, [focus])

  const upload = section === '' || section === 'new'
  let title: ReactNode = <h1>Analyze email</h1>
  let page = <NewPage />
  if (section === 'cases' && id) {
    title = (
      <p className="flex items-center gap-1.5">
        <a className="text-muted hover:text-ink" href="#/cases">
          Cases
        </a>
        <Icon name="chevron" className="text-muted size-3.5" />
        <span className="font-semibold">#{id}</span>
      </p>
    )
    page = <CasePage key={id} id={Number(id)} duplicate={extra === 'duplicate'} />
  } else if (section === 'cases' || section === 'search') {
    title = <h1>Cases</h1>
    page = <CasesPage key={id ?? ''} initial={section === 'search' ? (id ?? '') : ''} />
  } else if (section === 'dashboard') {
    title = <h1>Dashboard</h1>
    page = <DashboardPage />
  } else if (section === 'iocs') {
    title = <h1>IOC explorer</h1>
    page = <IocsPage />
  } else if (section === 'settings') {
    title = <h1>Settings</h1>
    page = <SettingsPage />
  }

  return (
    <div className="flex min-h-dvh">
      {!focus && (
        <Sidebar
          section={section === 'search' ? 'cases' : section === 'new' ? '' : section}
          inCase={inCase}
        />
      )}
      <div className="min-w-0 flex-1">
        <header className="bg-paper border-line sticky top-0 z-20 flex h-14 items-center gap-3 border-b px-4 md:px-6">
          <a href="#/" aria-label="PhishTrace home" className="md:hidden">
            <Icon name="brand" className="text-accent size-6" />
          </a>
          <div className="mr-auto min-w-0">{title}</div>
          <HeaderTools />
          {!upload && (
            <a href="#/" className="btn btn-primary hidden sm:inline-flex">
              <Icon name="plus" />
              Analyze email
            </a>
          )}
          <BackendStatus />
        </header>
        <main
          className={`mx-auto w-full min-w-0 p-4 pb-24 md:p-6 ${inCase ? 'max-w-[112rem]' : 'max-w-[90rem]'}`}
        >
          <FocusMode value={{ focus, setFocus }}>{page}</FocusMode>
        </main>
      </div>
      <TabBar section={section === 'search' ? 'cases' : section === 'new' ? '' : section} />
    </div>
  )
}
