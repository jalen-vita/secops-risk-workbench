import { useEffect, useState } from 'react'
import { Layout } from './components/Layout'
import { Dashboard } from './pages/Dashboard'
import { AlertTriage } from './pages/AlertTriage'
import { CveBoard } from './pages/CveBoard'
import { NistChecklist } from './pages/NistChecklist'
import { PoamTracker } from './pages/PoamTracker'

export type RouteId = 'overview' | 'alerts' | 'cves' | 'nist' | 'poam'

const ROUTES: Record<string, RouteId> = {
  '/': 'overview',
  '/alerts': 'alerts',
  '/cves': 'cves',
  '/nist': 'nist',
  '/poam': 'poam',
}

function readRoute(): RouteId {
  const hash = window.location.hash.replace(/^#/, '') || '/'
  return ROUTES[hash] ?? 'overview'
}

export default function App() {
  const [route, setRoute] = useState<RouteId>(() => readRoute())

  useEffect(() => {
    const onHash = () => setRoute(readRoute())
    window.addEventListener('hashchange', onHash)
    if (!window.location.hash) {
      window.location.hash = '#/'
    }
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  return (
    <Layout route={route}>
      {route === 'overview' && <Dashboard />}
      {route === 'alerts' && <AlertTriage />}
      {route === 'cves' && <CveBoard />}
      {route === 'nist' && <NistChecklist />}
      {route === 'poam' && <PoamTracker />}
    </Layout>
  )
}
