import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import type {
  Alert,
  AlertStatus,
  CveItem,
  CveStatus,
  NistControl,
  PoamItem,
  WorkbenchState,
} from '../types'
import { loadState, resetState, saveState } from '../lib/storage'
import { addPoamItem, toggleMilestone, updatePoamItem } from '../lib/poam'
import { updateControl } from '../lib/nistPosture'
import { scoreCveItem } from '../lib/cveScoring'

interface WorkbenchContextValue {
  state: WorkbenchState
  setAlerts: (alerts: Alert[]) => void
  updateAlert: (id: string, patch: Partial<Alert>) => void
  setAlertStatus: (id: string, status: AlertStatus) => void
  toggleAlertCheck: (alertId: string, checkId: string) => void
  setCves: (cves: CveItem[]) => void
  updateCve: (id: string, patch: Partial<CveItem>) => void
  setCveStatus: (id: string, status: CveStatus) => void
  addCveToPoam: (id: string) => void
  setControls: (controls: NistControl[]) => void
  patchControl: (id: string, patch: Partial<Pick<NistControl, 'status' | 'evidence'>>) => void
  setPoam: (poam: PoamItem[]) => void
  createPoam: (input: Parameters<typeof addPoamItem>[1]) => void
  patchPoam: (id: string, patch: Partial<Pick<PoamItem, 'status' | 'owner' | 'targetDate' | 'weakness'>>) => void
  flipMilestone: (itemId: string, milestoneId: string) => void
  restoreDemoData: () => void
}

const WorkbenchContext = createContext<WorkbenchContextValue | null>(null)

export function WorkbenchProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<WorkbenchState>(() => loadState())

  useEffect(() => {
    saveState(state)
  }, [state])

  const value = useMemo<WorkbenchContextValue>(
    () => ({
      state,
      setAlerts: (alerts) => setState((current) => ({ ...current, alerts })),
      updateAlert: (id, patch) =>
        setState((current) => ({
          ...current,
          alerts: current.alerts.map((alert) => (alert.id === id ? { ...alert, ...patch } : alert)),
        })),
      setAlertStatus: (id, status) =>
        setState((current) => ({
          ...current,
          alerts: current.alerts.map((alert) => (alert.id === id ? { ...alert, status } : alert)),
        })),
      toggleAlertCheck: (alertId, checkId) =>
        setState((current) => ({
          ...current,
          alerts: current.alerts.map((alert) =>
            alert.id === alertId
              ? {
                  ...alert,
                  checklist: alert.checklist.map((item) =>
                    item.id === checkId ? { ...item, done: !item.done } : item,
                  ),
                }
              : alert,
          ),
        })),
      setCves: (cves) => setState((current) => ({ ...current, cves })),
      updateCve: (id, patch) =>
        setState((current) => ({
          ...current,
          cves: current.cves.map((item) => (item.id === id ? { ...item, ...patch } : item)),
        })),
      setCveStatus: (id, status) =>
        setState((current) => ({
          ...current,
          cves: current.cves.map((item) => (item.id === id ? { ...item, status } : item)),
        })),
      addCveToPoam: (id) =>
        setState((current) => {
          const cve = current.cves.find((item) => item.id === id)
          if (!cve) return current
          const already = current.poam.some((item) => item.source === cve.cveId && item.weakness.includes(cve.asset))
          if (already) return current
          const { priority } = scoreCveItem(cve)
          return {
            ...current,
            poam: addPoamItem(current.poam, {
              riskId: cve.cveId,
              weakness: `${cve.title} on ${cve.asset} (${cve.assetIp}).`,
              severity: priority,
              owner: cve.owner,
              targetDate: cve.targetDate,
              source: cve.cveId,
              milestones: [
                'Confirm affected version on the asset',
                'Apply the vendor fix or compensating control',
                'Retest and attach evidence',
              ],
            }),
          }
        }),
      setControls: (controls) => setState((current) => ({ ...current, controls })),
      patchControl: (id, patch) =>
        setState((current) => ({
          ...current,
          controls: updateControl(current.controls, id, patch),
        })),
      setPoam: (poam) => setState((current) => ({ ...current, poam })),
      createPoam: (input) =>
        setState((current) => ({ ...current, poam: addPoamItem(current.poam, input) })),
      patchPoam: (id, patch) =>
        setState((current) => ({ ...current, poam: updatePoamItem(current.poam, id, patch) })),
      flipMilestone: (itemId, milestoneId) =>
        setState((current) => ({
          ...current,
          poam: toggleMilestone(current.poam, itemId, milestoneId),
        })),
      restoreDemoData: () => setState(resetState()),
    }),
    [state],
  )

  return <WorkbenchContext.Provider value={value}>{children}</WorkbenchContext.Provider>
}

export function useWorkbench(): WorkbenchContextValue {
  const value = useContext(WorkbenchContext)
  if (!value) {
    throw new Error('useWorkbench must be used inside WorkbenchProvider')
  }
  return value
}
