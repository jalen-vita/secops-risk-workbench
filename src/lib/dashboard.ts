import type { Alert, DashboardKpis, WorkbenchState } from '../types'
import { remediationProgress } from './cveScoring'
import { nistReadiness } from './nistPosture'
import { openPoamCount, overdueCount } from './poam'

export function isOpenAlert(alert: Alert): boolean {
  return alert.status !== 'Closed'
}

export function openCriticalHighAlerts(alerts: Alert[]): number {
  return alerts.filter(
    (alert) => isOpenAlert(alert) && (alert.severity === 'Critical' || alert.severity === 'High'),
  ).length
}

export function computeKpis(state: WorkbenchState, today?: string): DashboardKpis {
  return {
    openCriticalHighAlerts: openCriticalHighAlerts(state.alerts),
    cveRemediationProgress: remediationProgress(state.cves),
    nistReadiness: nistReadiness(state.controls),
    openPoamItems: openPoamCount(state.poam),
    overdueMilestones: overdueCount(state.poam, today),
  }
}

export function severityBreakdown(alerts: Alert[]): Record<string, number> {
  return {
    Critical: alerts.filter((alert) => alert.severity === 'Critical' && isOpenAlert(alert)).length,
    High: alerts.filter((alert) => alert.severity === 'High' && isOpenAlert(alert)).length,
    Medium: alerts.filter((alert) => alert.severity === 'Medium' && isOpenAlert(alert)).length,
    Low: alerts.filter((alert) => alert.severity === 'Low' && isOpenAlert(alert)).length,
  }
}
