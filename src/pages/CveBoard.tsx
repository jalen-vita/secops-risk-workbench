import { useMemo, useState } from 'react'
import { useWorkbench } from '../state/WorkbenchContext'
import type { CvePriority, CveStatus, Exposure } from '../types'
import { filterCves, scoreCveItem, sortCvesByScore } from '../lib/cveScoring'

export function CveBoard() {
  const { state, setCveStatus, updateCve, addCveToPoam } = useWorkbench()
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState<CveStatus | 'All'>('All')
  const [priority, setPriority] = useState<CvePriority | 'All'>('All')
  const [exposure, setExposure] = useState<Exposure | 'All'>('All')
  const [notice, setNotice] = useState('')

  const rows = useMemo(
    () => sortCvesByScore(filterCves(state.cves, { query, status, priority, exposure })),
    [state.cves, query, status, priority, exposure],
  )

  const onPoam = (cveId: string, asset: string) =>
    state.poam.some((item) => item.source === cveId && item.weakness.includes(asset))

  return (
    <section>
      <header className="page-head">
        <div>
          <p className="eyebrow">Vulnerability and CVE prioritization</p>
          <h1>Score findings by CVSS, asset value, and exposure</h1>
          <p className="lede">
            I rank synthetic CVEs with a simple score: CVSS weight, asset criticality, and whether
            the host is internet-facing. From here I can assign an owner, set a target date, and
            add the item to the POA&M register.
          </p>
        </div>
      </header>

      <div className="filters">
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search CVE, asset, or owner"
        />
        <select value={status} onChange={(event) => setStatus(event.target.value as CveStatus | 'All')}>
          <option>All</option>
          <option>Open</option>
          <option>In Progress</option>
          <option>Remediated</option>
          <option>Accepted</option>
        </select>
        <select
          value={priority}
          onChange={(event) => setPriority(event.target.value as CvePriority | 'All')}
        >
          <option>All</option>
          <option>Critical</option>
          <option>High</option>
          <option>Medium</option>
          <option>Low</option>
        </select>
        <select
          value={exposure}
          onChange={(event) => setExposure(event.target.value as Exposure | 'All')}
        >
          <option value="All">All exposure</option>
          <option value="internet-facing">internet-facing</option>
          <option value="internal">internal</option>
        </select>
      </div>

      {notice && <p className="notice">{notice}</p>}

      <div className="cve-list">
        {rows.map((item) => {
          const scored = scoreCveItem(item)
          const already = onPoam(item.cveId, item.asset)
          return (
            <article className="panel cve-card" key={item.id}>
              <div className="panel-head">
                <div>
                  <h2>
                    {item.cveId}{' '}
                    <span className={`pill sev-${scored.priority.toLowerCase()}`}>{scored.priority}</span>
                  </h2>
                  <p>{item.title}</p>
                  <p className="muted">
                    {item.asset} ({item.assetIp}) · {item.criticality} · {item.exposure} · CVSS{' '}
                    {item.cvss.toFixed(1)} · score {scored.score}
                  </p>
                </div>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => {
                    addCveToPoam(item.id)
                    setNotice(`${item.cveId} on ${item.asset} is on the POA&M register.`)
                  }}
                >
                  {already ? 'On POA&M' : 'Add to POA&M'}
                </button>
              </div>
              <div className="filters">
                <label>
                  Status
                  <select
                    value={item.status}
                    onChange={(event) => setCveStatus(item.id, event.target.value as CveStatus)}
                  >
                    <option>Open</option>
                    <option>In Progress</option>
                    <option>Remediated</option>
                    <option>Accepted</option>
                  </select>
                </label>
                <label>
                  Owner
                  <input
                    value={item.owner}
                    onChange={(event) => updateCve(item.id, { owner: event.target.value })}
                  />
                </label>
                <label>
                  Target
                  <input
                    type="date"
                    value={item.targetDate}
                    onChange={(event) => updateCve(item.id, { targetDate: event.target.value })}
                  />
                </label>
              </div>
              {item.notes && <p className="muted">{item.notes}</p>}
            </article>
          )
        })}
      </div>
    </section>
  )
}
