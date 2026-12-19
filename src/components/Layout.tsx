import type { ReactNode } from 'react'
import type { RouteId } from '../App'
import { useWorkbench } from '../state/WorkbenchContext'

const NAV: { id: RouteId; href: string; label: string }[] = [
  { id: 'overview', href: '#/', label: 'Overview' },
  { id: 'alerts', href: '#/alerts', label: 'Alert triage' },
  { id: 'cves', href: '#/cves', label: 'CVE board' },
  { id: 'nist', href: '#/nist', label: 'NIST posture' },
  { id: 'poam', href: '#/poam', label: 'POA&M tracker' },
]

export function Layout({ route, children }: { route: RouteId; children: ReactNode }) {
  const { restoreDemoData } = useWorkbench()

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">SR</span>
          <div>
            <strong>SecOps Workbench</strong>
            <p>Risk posture lab</p>
          </div>
        </div>
        <nav>
          {NAV.map((item) => (
            <a key={item.id} href={item.href} className={route === item.id ? 'active' : ''}>
              {item.label}
            </a>
          ))}
        </nav>
        <p className="sidebar-note">
          All hosts, IPs, and findings here are synthetic lab records for practice.
        </p>
        <button type="button" className="ghost" onClick={restoreDemoData}>
          Reset demo data
        </button>
      </aside>
      <main className="content">{children}</main>
    </div>
  )
}
