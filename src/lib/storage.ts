import type { WorkbenchState } from '../types'
import { seedState } from '../data/seed'

export const STORAGE_KEY = 'secops-risk-workbench-state'

export function loadState(): WorkbenchState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return structuredClone(seedState)
    const parsed = JSON.parse(raw) as WorkbenchState
    if (!parsed.alerts || !parsed.cves || !parsed.controls || !parsed.poam) {
      return structuredClone(seedState)
    }
    return parsed
  } catch {
    return structuredClone(seedState)
  }
}

export function saveState(state: WorkbenchState): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(state))
}

export function resetState(): WorkbenchState {
  const next = structuredClone(seedState)
  saveState(next)
  return next
}
