import { describe, expect, it } from 'vitest'
import { seedPoam, seedState } from '../data/seed'
import { computeKpis } from './dashboard'
import { exportStatusBriefCsv, exportStatusBriefMarkdown } from './exportBrief'
import {
  addPoamItem,
  exportPoamCsv,
  exportPoamMarkdown,
  isOverdue,
  milestoneProgress,
  openPoamCount,
  overdueCount,
  toggleMilestone,
  updatePoamItem,
} from './poam'

describe('POA&M export and state logic', () => {
  it('flags overdue open items and ignores completed work', () => {
    expect(isOverdue(seedPoam[1], '2026-12-19')).toBe(true)
    expect(isOverdue(seedPoam[4], '2026-12-19')).toBe(false)
    expect(overdueCount(seedPoam, '2026-12-19')).toBeGreaterThan(0)
    expect(openPoamCount(seedPoam)).toBe(4)
  })

  it('adds a new item with default milestones', () => {
    const next = addPoamItem(seedPoam, {
      riskId: 'RISK-NEW-01',
      weakness: 'Lab DNS logging is incomplete.',
      severity: 'Medium',
      owner: 'Detect team',
      targetDate: '2027-01-30',
    })
    expect(next[0].riskId).toBe('RISK-NEW-01')
    expect(next[0].milestones).toHaveLength(3)
    expect(next).toHaveLength(seedPoam.length + 1)
  })

  it('toggles milestones and completes the item when every milestone is done', () => {
    let items = seedPoam
    const target = items[3]
    for (const milestone of target.milestones) {
      items = toggleMilestone(items, target.id, milestone.id)
    }
    const updated = items.find((item) => item.id === target.id)
    expect(updated?.status).toBe('Completed')
    expect(milestoneProgress(updated!)).toBe(100)
  })

  it('updates owner and status without changing other items', () => {
    const next = updatePoamItem(seedPoam, 'POAM-003', { status: 'At Risk', owner: 'Jalen Boyd' })
    expect(next.find((item) => item.id === 'POAM-003')?.owner).toBe('Jalen Boyd')
    expect(next.find((item) => item.id === 'POAM-001')?.owner).toBe('Platform team')
  })

  it('exports CSV and Markdown status briefs', () => {
    const csv = exportPoamCsv(seedPoam)
    expect(csv.split('\n')[0]).toContain('riskId')
    expect(csv).toContain('POAM-002')

    const markdown = exportPoamMarkdown(seedPoam, '2026-12-19')
    expect(markdown).toContain('# POA&M status brief')
    expect(markdown).toContain('Overdue items:')
    expect(markdown).toContain('RISK-WEB-02')
  })

  it('builds dashboard KPIs and a full status brief from workbench state', () => {
    const kpis = computeKpis(seedState, '2026-12-19')
    expect(kpis.openCriticalHighAlerts).toBeGreaterThan(0)
    expect(kpis.cveRemediationProgress).toBe(30)
    expect(kpis.openPoamItems).toBe(4)
    expect(kpis.nistReadiness).toBeGreaterThan(0)

    const brief = exportStatusBriefMarkdown(seedState, '2026-12-19')
    expect(brief).toContain('Open critical and high alerts')
    expect(brief).toContain('synthetic lab records')

    const csv = exportStatusBriefCsv(seedState, '2026-12-19')
    expect(csv).toContain('nistReadiness')
  })
})
