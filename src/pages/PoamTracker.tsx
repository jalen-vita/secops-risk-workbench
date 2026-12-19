import { useState } from 'react'
import { useWorkbench } from '../state/WorkbenchContext'
import type { PoamStatus, Severity } from '../types'
import { downloadText, exportPoamCsv, exportPoamMarkdown } from '../lib/exportBrief'
import { isOverdue, milestoneProgress } from '../lib/poam'

export function PoamTracker() {
  const { state, createPoam, patchPoam, flipMilestone } = useWorkbench()
  const [riskId, setRiskId] = useState('')
  const [weakness, setWeakness] = useState('')
  const [owner, setOwner] = useState('')
  const [targetDate, setTargetDate] = useState('2027-01-15')
  const [severity, setSeverity] = useState<Severity>('Medium')

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">Program and risk tracker</p>
          <h1>POA&M register</h1>
          <p className="lede">
            I track each weakness with an owner, milestone checklist, target date, and status.
            New items can come from the CVE board or from the form below.
          </p>
        </div>
        <div className="head-actions">
          <button
            type="button"
            onClick={() => downloadText('poam-status.md', exportPoamMarkdown(state.poam), 'text/markdown')}
          >
            Export Markdown brief
          </button>
          <button
            type="button"
            className="secondary"
            onClick={() => downloadText('poam-status.csv', exportPoamCsv(state.poam), 'text/csv')}
          >
            Export CSV
          </button>
        </div>
      </header>

      <article className="panel">
        <h2>Add a POA&M item</h2>
        <form
          className="poam-form"
          onSubmit={(event) => {
            event.preventDefault()
            if (!weakness.trim()) return
            createPoam({
              riskId: riskId || 'RISK-NEW',
              weakness,
              severity,
              owner,
              targetDate,
            })
            setRiskId('')
            setWeakness('')
            setOwner('')
          }}
        >
          <input value={riskId} onChange={(event) => setRiskId(event.target.value)} placeholder="Risk ID" />
          <input
            value={weakness}
            onChange={(event) => setWeakness(event.target.value)}
            placeholder="Weakness summary"
            required
          />
          <input value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="Owner" />
          <input type="date" value={targetDate} onChange={(event) => setTargetDate(event.target.value)} />
          <select value={severity} onChange={(event) => setSeverity(event.target.value as Severity)}>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
            <option>Low</option>
          </select>
          <button type="submit">Add item</button>
        </form>
      </article>

      <div className="poam-list">
        {state.poam.map((item) => (
          <article className="panel" key={item.id}>
            <div className="panel-head">
              <h2>
                {item.id} · {item.riskId}
              </h2>
              <span className={`pill sev-${item.severity.toLowerCase()}`}>{item.severity}</span>
            </div>
            <p>{item.weakness}</p>
            <p className="muted">
              Source: {item.source} · Progress {milestoneProgress(item)}%
              {isOverdue(item) ? ' · overdue' : ''}
            </p>
            <div className="filters">
              <label>
                Status
                <select
                  value={item.status}
                  onChange={(event) => patchPoam(item.id, { status: event.target.value as PoamStatus })}
                >
                  <option>On Track</option>
                  <option>At Risk</option>
                  <option>Delayed</option>
                  <option>Completed</option>
                </select>
              </label>
              <label>
                Owner
                <input
                  value={item.owner}
                  onChange={(event) => patchPoam(item.id, { owner: event.target.value })}
                />
              </label>
              <label>
                Target
                <input
                  type="date"
                  value={item.targetDate}
                  onChange={(event) => patchPoam(item.id, { targetDate: event.target.value })}
                />
              </label>
            </div>
            <ul className="checks">
              {item.milestones.map((milestone) => (
                <li key={milestone.id}>
                  <label>
                    <input
                      type="checkbox"
                      checked={milestone.done}
                      onChange={() => flipMilestone(item.id, milestone.id)}
                    />
                    {milestone.label}
                  </label>
                </li>
              ))}
            </ul>
          </article>
        ))}
      </div>
    </section>
  )
}
