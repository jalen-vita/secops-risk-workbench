import { useWorkbench } from '../state/WorkbenchContext'
import { computeKpis, severityBreakdown } from '../lib/dashboard'
import { readinessByFunction } from '../lib/nistPosture'
import { scoreCveItem, sortCvesByScore } from '../lib/cveScoring'
import { isOverdue } from '../lib/poam'
import {
  downloadText,
  exportStatusBriefCsv,
  exportStatusBriefMarkdown,
} from '../lib/exportBrief'

export function Dashboard() {
  const { state } = useWorkbench()
  const kpis = computeKpis(state)
  const severity = severityBreakdown(state.alerts)
  const functions = readinessByFunction(state.controls)
  const topCves = sortCvesByScore(
    state.cves.filter((item) => item.status === 'Open' || item.status === 'In Progress'),
  ).slice(0, 5)
  const maxSeverity = Math.max(1, ...Object.values(severity))

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">Overview and readiness</p>
          <h1>Current security posture</h1>
          <p className="lede">
            I use this page to see open alerts, patch progress, control readiness, and overdue
            POA&M work in one place before I write a status brief.
          </p>
        </div>
        <div className="head-actions">
          <button
            type="button"
            onClick={() =>
              downloadText(
                'status-brief.md',
                exportStatusBriefMarkdown(state),
                'text/markdown',
              )
            }
          >
            Export Status Brief (Markdown)
          </button>
          <button
            type="button"
            className="secondary"
            onClick={() =>
              downloadText('status-brief.csv', exportStatusBriefCsv(state), 'text/csv')
            }
          >
            Export Status Brief (CSV)
          </button>
        </div>
      </header>

      <div className="kpi-grid">
        <article className="kpi">
          <span>Open critical and high alerts</span>
          <strong>{kpis.openCriticalHighAlerts}</strong>
        </article>
        <article className="kpi">
          <span>CVE remediation progress</span>
          <strong>{kpis.cveRemediationProgress}%</strong>
        </article>
        <article className="kpi">
          <span>NIST control readiness</span>
          <strong>{kpis.nistReadiness}%</strong>
        </article>
        <article className="kpi">
          <span>Open POA&M items</span>
          <strong>{kpis.openPoamItems}</strong>
        </article>
        <article className="kpi warn">
          <span>Overdue milestones</span>
          <strong>{kpis.overdueMilestones}</strong>
        </article>
      </div>

      <div className="split">
        <article className="panel">
          <h2>Open alert severity</h2>
          <ul className="bars">
            {Object.entries(severity).map(([label, value]) => (
              <li key={label}>
                <span>{label}</span>
                <div className="bar-track">
                  <div
                    className={`bar-fill sev-${label.toLowerCase()}`}
                    style={{ width: `${(value / maxSeverity) * 100}%` }}
                  />
                </div>
                <em>{value}</em>
              </li>
            ))}
          </ul>
        </article>
        <article className="panel">
          <h2>NIST CSF 2.0 function readiness</h2>
          <ul className="bars">
            {Object.entries(functions).map(([label, value]) => (
              <li key={label}>
                <span>{label}</span>
                <div className="bar-track">
                  <div className="bar-fill accent" style={{ width: `${value}%` }} />
                </div>
                <em>{value}%</em>
              </li>
            ))}
          </ul>
        </article>
      </div>

      <div className="split">
        <article className="panel">
          <h2>Highest priority open CVEs</h2>
          <table>
            <thead>
              <tr>
                <th>CVE</th>
                <th>Asset</th>
                <th>Score</th>
                <th>Owner</th>
              </tr>
            </thead>
            <tbody>
              {topCves.map((item) => {
                const scored = scoreCveItem(item)
                return (
                  <tr key={item.id}>
                    <td>{item.cveId}</td>
                    <td>{item.asset}</td>
                    <td>
                      {scored.score} ({scored.priority})
                    </td>
                    <td>{item.owner}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </article>
        <article className="panel">
          <h2>POA&M items that need attention</h2>
          <ul className="plain-list">
            {state.poam
              .filter((item) => item.status !== 'Completed')
              .map((item) => (
                <li key={item.id}>
                  <strong>{item.id}</strong> {item.weakness}
                  <span>
                    {item.status}
                    {isOverdue(item) ? ', overdue' : ''} · {item.owner} · {item.targetDate}
                  </span>
                </li>
              ))}
          </ul>
        </article>
      </div>
    </section>
  )
}
