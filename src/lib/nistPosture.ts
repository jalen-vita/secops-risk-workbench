import type { ControlStatus, NistControl, NistFunction } from '../types'

export const NIST_FUNCTIONS: NistFunction[] = [
  'Govern',
  'Identify',
  'Protect',
  'Detect',
  'Respond',
  'Recover',
]

const STATUS_WEIGHT: Record<ControlStatus, number> = {
  Implemented: 1,
  Partial: 0.5,
  Planned: 0,
}

export function controlWeight(status: ControlStatus): number {
  return STATUS_WEIGHT[status]
}

export function nistReadiness(controls: NistControl[]): number {
  if (controls.length === 0) return 0
  const earned = controls.reduce((sum, control) => sum + controlWeight(control.status), 0)
  return Math.round((earned / controls.length) * 100)
}

export function readinessByFunction(
  controls: NistControl[],
): Record<NistFunction, number> {
  const result = {} as Record<NistFunction, number>
  for (const fn of NIST_FUNCTIONS) {
    result[fn] = nistReadiness(controls.filter((control) => control.function === fn))
  }
  return result
}

export function countByStatus(controls: NistControl[]): Record<ControlStatus, number> {
  return {
    Implemented: controls.filter((control) => control.status === 'Implemented').length,
    Partial: controls.filter((control) => control.status === 'Partial').length,
    Planned: controls.filter((control) => control.status === 'Planned').length,
  }
}

export function updateControl(
  controls: NistControl[],
  id: string,
  patch: Partial<Pick<NistControl, 'status' | 'evidence'>>,
): NistControl[] {
  return controls.map((control) => (control.id === id ? { ...control, ...patch } : control))
}
