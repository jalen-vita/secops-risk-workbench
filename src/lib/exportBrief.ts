import type { WorkbenchState } from '../types'
import { computeKpis, severityBreakdown } from './dashboard'
import { scoreCveItem } from './cveScoring'
import { readinessByFunction } from './nistPosture'
import { exportPoamCsv, exportPoamMarkdown, isOverdue, todayIso } from './poam'

export function exportStatusBriefMarkdown(state: WorkbenchState, today = todayIso()): string {
  const kpis = computeKpis(state, today)
  const severity = severityBreakdown(state.alerts)
  const functions = readinessByFunction(state.controls)
  const openCves = state.cves
    .filter((item) => item.status === 'Open' || item.status === 'In Progress')
    .map((item) => ({ item, ...scoreCveItem(item) }))
    .sort((a, b) => b.score - a.score)

  const lines = [
    '# SecOps and risk posture status brief',
    '',
    `Generated: ${today}`,
    'Data note: all hosts, IPs, and findings in this brief are synthetic lab records.',
    '',
    '## Current posture',
    '',
    `- Open critical and high alerts: ${kpis.openCriticalHighAlerts}`,
    `- CVE remediation progress: ${kpis.cveRemediationProgress}%`,
    `- NIST control readiness: ${kpis.nistReadiness}%`,
    `- Open POA&M items: ${kpis.openPoamItems}`,
    `- Overdue milestones: ${kpis.overdueMilestones}`,
    '',
    '## Open alert severity mix',
    '',
    `- Critical: ${severity.Critical}`,
    `- High: ${severity.High}`,
    `- Medium: ${severity.Medium}`,
    `- Low: ${severity.Low}`,
    '',
    '## NIST CSF 2.0 function readiness',
    '',
    ...Object.entries(functions).map(([name, value]) => `- ${name}: ${value}%`),
    '',
    '## Highest priority open CVEs',
    '',
  ]

  for (const row of openCves.slice(0, 8)) {
    lines.push(
      `- ${row.item.cveId} on ${row.item.asset} (${row.item.exposure}): score ${row.score}, ${row.priority}, owner ${row.item.owner}, target ${row.item.targetDate}`,
    )
  }

  lines.push('', '## Open POA&M risks', '')
  for (const item of state.poam.filter((entry) => entry.status !== 'Completed')) {
    const overdue = isOverdue(item, today) ? ' overdue' : ''
    lines.push(
      `- ${item.id} ${item.riskId}: ${item.weakness} [${item.severity}, ${item.status}${overdue}] owner ${item.owner}, target ${item.targetDate}`,
    )
  }

  lines.push('', '## Open alerts needing attention', '')
  for (const alert of state.alerts.filter((entry) => entry.status !== 'Closed')) {
    lines.push(
      `- ${alert.id} ${alert.title} [${alert.severity}, ${alert.status}] ${alert.sourceIp} to ${alert.destIp} on ${alert.asset}`,
    )
  }

  return lines.join('\n')
}

export function exportStatusBriefCsv(state: WorkbenchState, today = todayIso()): string {
  const kpis = computeKpis(state, today)
  const rows = [
    ['section', 'metric', 'value'],
    ['kpi', 'openCriticalHighAlerts', String(kpis.openCriticalHighAlerts)],
    ['kpi', 'cveRemediationProgress', String(kpis.cveRemediationProgress)],
    ['kpi', 'nistReadiness', String(kpis.nistReadiness)],
    ['kpi', 'openPoamItems', String(kpis.openPoamItems)],
    ['kpi', 'overdueMilestones', String(kpis.overdueMilestones)],
  ]

  for (const item of state.poam) {
    rows.push(['poam', item.id, `${item.riskId}|${item.status}|${item.owner}|${item.targetDate}`])
  }
  for (const alert of state.alerts.filter((entry) => entry.status !== 'Closed')) {
    rows.push(['alert', alert.id, `${alert.severity}|${alert.status}|${alert.asset}`])
  }

  return rows.map((row) => row.map((cell) => `"${cell.replace(/"/g, '""')}"`).join(',')).join('\n')
}

export function downloadText(filename: string, contents: string, mime: string): void {
  const blob = new Blob([contents], { type: mime })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

export { exportPoamCsv, exportPoamMarkdown }
