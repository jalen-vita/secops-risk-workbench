export type Severity = 'Critical' | 'High' | 'Medium' | 'Low'
export type AlertStatus = 'New' | 'Triaging' | 'Contained' | 'Closed'
export type AlertType =
  | 'SSH brute force'
  | 'Privilege escalation'
  | 'Suspicious outbound DNS/beaconing'
  | 'Port scan'
  | 'Unauthorized config change'
  | 'Phishing credential attempt'

export type MitreTactic =
  | 'Reconnaissance'
  | 'Initial Access'
  | 'Credential Access'
  | 'Privilege Escalation'
  | 'Defense Evasion'
  | 'Command and Control'
  | 'Discovery'
  | 'Lateral Movement'

export interface ChecklistItem {
  id: string
  label: string
  done: boolean
}

export interface Alert {
  id: string
  title: string
  type: AlertType
  severity: Severity
  tactic: MitreTactic
  status: AlertStatus
  sourceIp: string
  destIp: string
  asset: string
  detectedAt: string
  summary: string
  notes: string
  checklist: ChecklistItem[]
}

export type AssetCriticality = 'Low' | 'Medium' | 'High' | 'Critical'
export type Exposure = 'internet-facing' | 'internal'
export type CveStatus = 'Open' | 'In Progress' | 'Remediated' | 'Accepted'
export type CvePriority = 'Critical' | 'High' | 'Medium' | 'Low'

export interface CveItem {
  id: string
  cveId: string
  title: string
  cvss: number
  asset: string
  assetIp: string
  criticality: AssetCriticality
  exposure: Exposure
  status: CveStatus
  owner: string
  targetDate: string
  notes: string
}

export type NistFunction =
  | 'Govern'
  | 'Identify'
  | 'Protect'
  | 'Detect'
  | 'Respond'
  | 'Recover'

export type ControlStatus = 'Implemented' | 'Partial' | 'Planned'

export interface NistControl {
  id: string
  function: NistFunction
  title: string
  description: string
  status: ControlStatus
  evidence: string
}

export type PoamStatus = 'On Track' | 'At Risk' | 'Delayed' | 'Completed'

export interface PoamMilestone {
  id: string
  label: string
  done: boolean
}

export interface PoamItem {
  id: string
  riskId: string
  weakness: string
  severity: Severity
  owner: string
  targetDate: string
  status: PoamStatus
  source: string
  milestones: PoamMilestone[]
}

export interface WorkbenchState {
  alerts: Alert[]
  cves: CveItem[]
  controls: NistControl[]
  poam: PoamItem[]
}

export type LogFindingKind =
  | 'brute_force'
  | 'privilege_escalation'
  | 'port_scan'
  | 'suspicious_outbound'

export interface LogIocs {
  ips: string[]
  usernames: string[]
  ports: number[]
}

export interface LogFinding {
  kind: LogFindingKind
  severity: Severity
  title: string
  evidence: string[]
  iocs: LogIocs
  recommendations: string[]
}

export interface LogAnalysis {
  findings: LogFinding[]
  iocs: LogIocs
  lineCount: number
  parsedCount: number
}

export interface DashboardKpis {
  openCriticalHighAlerts: number
  cveRemediationProgress: number
  nistReadiness: number
  openPoamItems: number
  overdueMilestones: number
}
