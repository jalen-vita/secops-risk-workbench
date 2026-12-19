import { useMemo, useState } from 'react'
import { useWorkbench } from '../state/WorkbenchContext'
import type { AlertStatus, AlertType, Severity } from '../types'
import { SAMPLE_LOG_BUTTONS } from '../data/sampleLogs'
import { analyzeSecurityLogs, formatAnalysisMarkdown } from '../lib/logAnalyzer'
import { downloadText } from '../lib/exportBrief'

const STATUSES: AlertStatus[] = ['New', 'Triaging', 'Contained', 'Closed']
const SEVERITIES: Array<Severity | 'All'> = ['All', 'Critical', 'High', 'Medium', 'Low']
const TYPES: Array<AlertType | 'All'> = [
  'All',
  'SSH brute force',
  'Privilege escalation',
  'Suspicious outbound DNS/beaconing',
  'Port scan',
  'Unauthorized config change',
  'Phishing credential attempt',
]

export function AlertTriage() {
  const { state, updateAlert, setAlertStatus, toggleAlertCheck } = useWorkbench()
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState<Severity | 'All'>('All')
  const [status, setStatus] = useState<AlertStatus | 'All'>('All')
  const [type, setType] = useState<AlertType | 'All'>('All')
  const [selectedId, setSelectedId] = useState(state.alerts[0]?.id ?? '')
  const [logText, setLogText] = useState('')
  const analysis = useMemo(() => (logText.trim() ? analyzeSecurityLogs(logText) : null), [logText])

  const filtered = state.alerts.filter((alert) => {
    if (severity !== 'All' && alert.severity !== severity) return false
    if (status !== 'All' && alert.status !== status) return false
    if (type !== 'All' && alert.type !== type) return false
    const haystack = [alert.id, alert.title, alert.asset, alert.sourceIp, alert.destIp, alert.tactic]
      .join(' ')
      .toLowerCase()
    return haystack.includes(query.trim().toLowerCase())
  })

  const selected = state.alerts.find((alert) => alert.id === selectedId) ?? filtered[0]

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">Alert and security log triage</p>
          <h1>Work the queue, then check the raw logs</h1>
          <p className="lede">
            I filter the synthetic alert queue, write notes, and walk the containment checklist.
            The log analyzer below picks out brute force, privilege escalation, port scans, and
            suspicious outbound traffic.
          </p>
        </div>
      </header>

      <div className="filters">
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search alerts, assets, or IPs"
        />
        <select value={severity} onChange={(event) => setSeverity(event.target.value as Severity | 'All')}>
          {SEVERITIES.map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
        <select value={status} onChange={(event) => setStatus(event.target.value as AlertStatus | 'All')}>
          <option>All</option>
          {STATUSES.map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
        <select value={type} onChange={(event) => setType(event.target.value as AlertType | 'All')}>
          {TYPES.map((item) => (
            <option key={item}>{item}</option>
          ))}
        </select>
      </div>

      <div className="split wide-left">
        <article className="panel">
          <h2>Alert queue</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Alert</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Tactic</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((alert) => (
                  <tr
                    key={alert.id}
                    className={selected?.id === alert.id ? 'selected' : ''}
                    onClick={() => setSelectedId(alert.id)}
                  >
                    <td>{alert.id}</td>
                    <td>
                      {alert.title}
                      <small>
                        {alert.asset} · {alert.sourceIp}
                      </small>
                    </td>
                    <td>
                      <span className={`pill sev-${alert.severity.toLowerCase()}`}>{alert.severity}</span>
                    </td>
                    <td>{alert.status}</td>
                    <td>{alert.tactic}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>

        {selected && (
          <article className="panel">
            <h2>{selected.id}</h2>
            <p>{selected.summary}</p>
            <dl className="meta">
              <div>
                <dt>Asset</dt>
                <dd>
                  {selected.asset} ({selected.destIp})
                </dd>
              </div>
              <div>
                <dt>Source</dt>
                <dd>{selected.sourceIp}</dd>
              </div>
              <div>
                <dt>MITRE tactic</dt>
                <dd>{selected.tactic}</dd>
              </div>
            </dl>
            <label>
              Status
              <select
                value={selected.status}
                onChange={(event) => setAlertStatus(selected.id, event.target.value as AlertStatus)}
              >
                {STATUSES.map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
            </label>
            <label>
              Analyst notes
              <textarea
                value={selected.notes}
                onChange={(event) => updateAlert(selected.id, { notes: event.target.value })}
                rows={4}
              />
            </label>
            <h3>Containment checklist</h3>
            <ul className="checks">
              {selected.checklist.map((item) => (
                <li key={item.id}>
                  <label>
                    <input
                      type="checkbox"
                      checked={item.done}
                      onChange={() => toggleAlertCheck(selected.id, item.id)}
                    />
                    {item.label}
                  </label>
                </li>
              ))}
            </ul>
          </article>
        )}
      </div>

      <article className="panel analyzer">
        <h2>Security log analyzer</h2>
        <p>
          Paste auth logs, firewall logs, or syslog entries. I also keep four built-in samples so
          the detections are easy to try.
        </p>
        <div className="button-row">
          {SAMPLE_LOG_BUTTONS.map((sample) => (
            <button key={sample.id} type="button" className="secondary" onClick={() => setLogText(sample.text)}>
              {sample.label}
            </button>
          ))}
          <button type="button" className="ghost" onClick={() => setLogText('')}>
            Clear
          </button>
        </div>
        <textarea
          className="log-input"
          value={logText}
          onChange={(event) => setLogText(event.target.value)}
          placeholder="Paste log lines here"
          rows={10}
        />
        {analysis && (
          <div className="analysis">
            <p>
              Reviewed {analysis.lineCount} lines and found {analysis.findings.length} detection
              {analysis.findings.length === 1 ? '' : 's'}.
            </p>
            <p>
              <strong>IPs:</strong> {analysis.iocs.ips.join(', ') || 'none'}
            </p>
            <p>
              <strong>Usernames:</strong> {analysis.iocs.usernames.join(', ') || 'none'}
            </p>
            <p>
              <strong>Ports:</strong> {analysis.iocs.ports.join(', ') || 'none'}
            </p>
            {analysis.findings.map((finding) => (
              <div key={finding.kind} className="finding">
                <h3>
                  {finding.title}{' '}
                  <span className={`pill sev-${finding.severity.toLowerCase()}`}>{finding.severity}</span>
                </h3>
                <ul>
                  {finding.evidence.map((line) => (
                    <li key={line}>
                      <code>{line}</code>
                    </li>
                  ))}
                </ul>
                <p>Recommended triage and containment:</p>
                <ul>
                  {finding.recommendations.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ul>
              </div>
            ))}
            <button
              type="button"
              onClick={() =>
                downloadText('log-triage-summary.md', formatAnalysisMarkdown(analysis), 'text/markdown')
              }
            >
              Download triage summary
            </button>
          </div>
        )}
      </article>
    </section>
  )
}
