import { describe, expect, it } from 'vitest'
import { seedCves } from '../data/seed'
import {
  filterCves,
  priorityFromScore,
  remediationProgress,
  scoreCve,
  scoreCveItem,
  sortCvesByScore,
} from './cveScoring'

describe('CVE risk scoring', () => {
  it('scores an internet-facing critical asset higher than the same CVE on an internal low asset', () => {
    const exposed = scoreCve(8.1, 'Critical', 'internet-facing')
    const internal = scoreCve(8.1, 'Low', 'internal')
    expect(exposed).toBeGreaterThan(internal)
    expect(priorityFromScore(exposed)).toBe('Critical')
  })

  it('caps the score at 100 and maps priority bands', () => {
    expect(scoreCve(10, 'Critical', 'internet-facing')).toBe(100)
    expect(priorityFromScore(90)).toBe('Critical')
    expect(priorityFromScore(74)).toBe('High')
    expect(priorityFromScore(55)).toBe('Medium')
    expect(priorityFromScore(40)).toBe('Low')
  })

  it('computes remediation progress from remediated and accepted items', () => {
    expect(remediationProgress(seedCves)).toBe(30)
    expect(remediationProgress([])).toBe(0)
  })

  it('filters by status, priority, exposure, and query', () => {
    const openInternet = filterCves(seedCves, {
      status: 'Open',
      exposure: 'internet-facing',
    })
    expect(openInternet.every((item) => item.status === 'Open')).toBe(true)
    expect(openInternet.every((item) => item.exposure === 'internet-facing')).toBe(true)

    const critical = filterCves(seedCves, { priority: 'Critical' })
    expect(critical.length).toBeGreaterThan(0)
    expect(critical.every((item) => scoreCveItem(item).priority === 'Critical')).toBe(true)

    const searched = filterCves(seedCves, { query: 'jump-host' })
    expect(searched.every((item) => item.asset.includes('jump-host'))).toBe(true)
  })

  it('sorts higher scores first', () => {
    const sorted = sortCvesByScore(seedCves)
    const scores = sorted.map((item) => scoreCveItem(item).score)
    expect(scores).toEqual([...scores].sort((a, b) => b - a))
  })
})
