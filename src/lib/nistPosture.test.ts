import { beforeEach, describe, expect, it } from 'vitest'
import { seedControls, seedState } from '../data/seed'
import { loadState, resetState, saveState, STORAGE_KEY } from './storage'
import {
  countByStatus,
  nistReadiness,
  readinessByFunction,
  updateControl,
} from './nistPosture'

describe('NIST posture calculation', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('weights Implemented as 1, Partial as 0.5, and Planned as 0', () => {
    const controls = [
      { ...seedControls[0], status: 'Implemented' as const },
      { ...seedControls[1], status: 'Partial' as const },
      { ...seedControls[2], status: 'Planned' as const },
    ]
    expect(nistReadiness(controls)).toBe(50)
    expect(nistReadiness([])).toBe(0)
  })

  it('computes a live readiness score for the seed checklist', () => {
    const score = nistReadiness(seedControls)
    expect(score).toBeGreaterThan(0)
    expect(score).toBeLessThan(100)
    const counts = countByStatus(seedControls)
    expect(counts.Implemented + counts.Partial + counts.Planned).toBe(seedControls.length)
  })

  it('breaks readiness down by CSF function', () => {
    const byFunction = readinessByFunction(seedControls)
    expect(byFunction.Govern).toBeGreaterThanOrEqual(0)
    expect(byFunction.Detect).toBeGreaterThan(0)
    expect(Object.keys(byFunction)).toEqual([
      'Govern',
      'Identify',
      'Protect',
      'Detect',
      'Respond',
      'Recover',
    ])
  })

  it('updates a control and persists the checklist in localStorage', () => {
    const updated = updateControl(seedControls, 'GV.RM-01', {
      status: 'Implemented',
      evidence: 'Risk appetite signed by the lab owner.',
    })
    expect(updated.find((control) => control.id === 'GV.RM-01')?.status).toBe('Implemented')
    expect(nistReadiness(updated)).toBeGreaterThan(nistReadiness(seedControls))

    saveState({ ...seedState, controls: updated })
    expect(localStorage.getItem(STORAGE_KEY)).toContain('Risk appetite signed by the lab owner.')
    expect(loadState().controls.find((control) => control.id === 'GV.RM-01')?.status).toBe(
      'Implemented',
    )

    const restored = resetState()
    expect(restored.controls.find((control) => control.id === 'GV.RM-01')?.status).toBe('Planned')
  })
})
