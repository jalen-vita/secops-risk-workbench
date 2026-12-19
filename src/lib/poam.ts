import type { PoamItem, PoamStatus, Severity } from '../types'

export function todayIso(now = new Date()): string {
  return now.toISOString().slice(0, 10)
}

export function isOverdue(item: PoamItem, today = todayIso()): boolean {
  return item.status !== 'Completed' && item.targetDate < today
}

export function overdueCount(items: PoamItem[], today = todayIso()): number {
  return items.filter((item) => isOverdue(item, today)).length
}

export function openPoamCount(items: PoamItem[]): number {
  return items.filter((item) => item.status !== 'Completed').length
}

export function milestoneProgress(item: PoamItem): number {
  if (item.milestones.length === 0) return item.status === 'Completed' ? 100 : 0
  const done = item.milestones.filter((milestone) => milestone.done).length
  return Math.round((done / item.milestones.length) * 100)
}

export function addPoamItem(
  items: PoamItem[],
  input: {
    riskId: string
    weakness: string
    severity: Severity
    owner: string
    targetDate: string
    status?: PoamStatus
    source?: string
    milestones?: string[]
  },
): PoamItem[] {
  const nextId = `POAM-${String(items.length + 1).padStart(3, '0')}`
  const created: PoamItem = {
    id: nextId,
    riskId: input.riskId.trim() || nextId,
    weakness: input.weakness.trim(),
    severity: input.severity,
    owner: input.owner.trim() || 'Unassigned',
    targetDate: input.targetDate,
    status: input.status ?? 'On Track',
    source: input.source ?? 'Manual entry',
    milestones: (input.milestones ?? ['Confirm scope', 'Apply fix', 'Validate and close']).map(
      (label, index) => ({
        id: `${nextId}-M${index + 1}`,
        label,
        done: false,
      }),
    ),
  }
  return [created, ...items]
}

export function toggleMilestone(items: PoamItem[], itemId: string, milestoneId: string): PoamItem[] {
  return items.map((item) => {
    if (item.id !== itemId) return item
    const milestones = item.milestones.map((milestone) =>
      milestone.id === milestoneId ? { ...milestone, done: !milestone.done } : milestone,
    )
    const allDone = milestones.length > 0 && milestones.every((milestone) => milestone.done)
    return {
      ...item,
      milestones,
      status: allDone ? 'Completed' : item.status === 'Completed' ? 'On Track' : item.status,
    }
  })
}

export function updatePoamItem(
  items: PoamItem[],
  id: string,
  patch: Partial<Pick<PoamItem, 'status' | 'owner' | 'targetDate' | 'weakness'>>,
): PoamItem[] {
  return items.map((item) => (item.id === id ? { ...item, ...patch } : item))
}

function csvEscape(value: string): string {
  if (/[",\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`
  }
  return value
}

export function exportPoamCsv(items: PoamItem[]): string {
  const header = [
    'id',
    'riskId',
    'weakness',
    'severity',
    'owner',
    'targetDate',
    'status',
    'source',
    'milestoneProgress',
  ]
  const rows = items.map((item) =>
    [
      item.id,
      item.riskId,
      item.weakness,
      item.severity,
      item.owner,
      item.targetDate,
      item.status,
      item.source,
      String(milestoneProgress(item)),
    ]
      .map(csvEscape)
      .join(','),
  )
  return [header.join(','), ...rows].join('\n')
}

export function exportPoamMarkdown(items: PoamItem[], today = todayIso()): string {
  const open = items.filter((item) => item.status !== 'Completed')
  const lines = [
    '# POA&M status brief',
    '',
    `Generated: ${today}`,
    `Open items: ${open.length}`,
    `Overdue items: ${overdueCount(items, today)}`,
    '',
    '| ID | Risk | Severity | Owner | Target | Status | Progress |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ]

  for (const item of items) {
    lines.push(
      `| ${item.id} | ${item.riskId}: ${item.weakness} | ${item.severity} | ${item.owner} | ${item.targetDate} | ${item.status} | ${milestoneProgress(item)}% |`,
    )
  }

  lines.push('', '## Open milestones', '')
  for (const item of open) {
    lines.push(`### ${item.id} ${item.riskId}`)
    for (const milestone of item.milestones) {
      lines.push(`- [${milestone.done ? 'x' : ' '}] ${milestone.label}`)
    }
    lines.push('')
  }

  return lines.join('\n')
}
