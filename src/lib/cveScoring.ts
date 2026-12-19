import type {
  AssetCriticality,
  CveItem,
  CvePriority,
  CveStatus,
  Exposure,
} from '../types'

const CRITICALITY_POINTS: Record<AssetCriticality, number> = {
  Low: 4,
  Medium: 8,
  High: 12,
  Critical: 16,
}

export function scoreCve(
  cvss: number,
  criticality: AssetCriticality,
  exposure: Exposure,
): number {
  const boundedCvss = Math.min(10, Math.max(0, cvss))
  const exposurePoints = exposure === 'internet-facing' ? 14 : 4
  const raw = boundedCvss * 7 + CRITICALITY_POINTS[criticality] + exposurePoints
  return Math.min(100, Math.round(raw))
}

export function priorityFromScore(score: number): CvePriority {
  if (score >= 85) return 'Critical'
  if (score >= 70) return 'High'
  if (score >= 50) return 'Medium'
  return 'Low'
}

export function scoreCveItem(item: CveItem): { score: number; priority: CvePriority } {
  const score = scoreCve(item.cvss, item.criticality, item.exposure)
  return { score, priority: priorityFromScore(score) }
}

export function remediationProgress(items: CveItem[]): number {
  if (items.length === 0) return 0
  const done = items.filter((item) => item.status === 'Remediated' || item.status === 'Accepted').length
  return Math.round((done / items.length) * 100)
}

export function filterCves(
  items: CveItem[],
  filters: {
    query?: string
    status?: CveStatus | 'All'
    priority?: CvePriority | 'All'
    exposure?: Exposure | 'All'
  },
): CveItem[] {
  const query = (filters.query ?? '').trim().toLowerCase()
  return items.filter((item) => {
    const { priority } = scoreCveItem(item)
    if (filters.status && filters.status !== 'All' && item.status !== filters.status) return false
    if (filters.priority && filters.priority !== 'All' && priority !== filters.priority) return false
    if (filters.exposure && filters.exposure !== 'All' && item.exposure !== filters.exposure) {
      return false
    }
    if (!query) return true
    const haystack = [item.cveId, item.title, item.asset, item.owner, item.assetIp]
      .join(' ')
      .toLowerCase()
    return haystack.includes(query)
  })
}

export function sortCvesByScore(items: CveItem[]): CveItem[] {
  return [...items].sort((a, b) => scoreCveItem(b).score - scoreCveItem(a).score)
}
