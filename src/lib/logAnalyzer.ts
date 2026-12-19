import type { LogAnalysis, LogFinding, LogIocs, Severity } from '../types'

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g
const USER_PATTERNS = [
  /Failed password for (?:invalid user )?([A-Za-z0-9._-]+)/gi,
  /Accepted (?:password|publickey) for ([A-Za-z0-9._-]+)/gi,
  /sudo:\s+([A-Za-z0-9._-]+)\s*:/gi,
  /session opened for user ([A-Za-z0-9._-]+)/gi,
]
const DEST_PORT_PATTERNS = [
  /\bDPT=(\d{1,5})\b/gi,
  /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?):(\d{1,5})\b/g,
]
const IOC_PORT_PATTERNS = [
  /\bDPT=(\d{1,5})\b/gi,
  /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?):(\d{1,5})\b/g,
  /\bSPT=(\d{1,5})\b/gi,
  /\bport\s+(\d{1,5})\b/gi,
]

const FAILED_AUTH =
  /Failed password|authentication failure|Invalid user|Failed publickey|login failed/i
const PRIV_ESC =
  /sudo:|COMMAND=\/bin\/(?:ba)?sh|session opened for user root|usermod|privilege escalation|su:\s+\(to root\)|added .* to group (?:sudo|wheel|admin)/i
const PORT_SCAN_HINT = /port scan|nmap|syn sweep|port sweep|scan detected/i
const OUTBOUND_HINT =
  /outbound|beacon|C2|command and control|suspicious dns|query:|TXT query|connection to/i
const SUSPICIOUS_PORTS = new Set([4444, 1337, 6667, 31337, 8081, 8443, 53, 12345])

function unique<T>(values: T[]): T[] {
  return [...new Set(values)]
}

function extractIps(text: string): string[] {
  return unique(text.match(IPV4) ?? [])
}

function extractUsernames(text: string): string[] {
  const names: string[] = []
  for (const pattern of USER_PATTERNS) {
    pattern.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = pattern.exec(text)) !== null) {
      const name = match[1]
      if (
        name &&
        !['invalid', 'unknown', 'from'].includes(name.toLowerCase()) &&
        !name.toLowerCase().startsWith('pam_')
      ) {
        names.push(name)
      }
    }
  }
  return unique(names)
}

function extractPorts(text: string, patterns = IOC_PORT_PATTERNS): number[] {
  const ports: number[] = []
  for (const pattern of patterns) {
    pattern.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = pattern.exec(text)) !== null) {
      const port = Number(match[1])
      if (port >= 1 && port <= 65535) {
        ports.push(port)
      }
    }
  }
  return unique(ports).sort((a, b) => a - b)
}

function extractDestPorts(text: string): number[] {
  return extractPorts(text, DEST_PORT_PATTERNS)
}

function iocsFrom(lines: string[]): LogIocs {
  const blob = lines.join('\n')
  return {
    ips: extractIps(blob),
    usernames: extractUsernames(blob),
    ports: extractPorts(blob),
  }
}

function mergeIocs(groups: LogIocs[]): LogIocs {
  return {
    ips: unique(groups.flatMap((g) => g.ips)),
    usernames: unique(groups.flatMap((g) => g.usernames)),
    ports: unique(groups.flatMap((g) => g.ports)).sort((a, b) => a - b),
  }
}

function severityForCount(count: number, highAt: number, criticalAt: number): Severity {
  if (count >= criticalAt) return 'Critical'
  if (count >= highAt) return 'High'
  if (count >= 3) return 'Medium'
  return 'Low'
}

function detectBruteForce(lines: string[]): LogFinding | null {
  const failed = lines.filter((line) => FAILED_AUTH.test(line))
  if (failed.length < 5) return null

  const byIp = new Map<string, string[]>()
  for (const line of failed) {
    const ips = extractIps(line)
    const key = ips[0] ?? 'unknown-source'
    const bucket = byIp.get(key) ?? []
    bucket.push(line)
    byIp.set(key, bucket)
  }

  const bursts = [...byIp.entries()].filter(([, hits]) => hits.length >= 5)
  if (bursts.length === 0 && failed.length < 8) return null

  const evidence = (bursts.length > 0 ? bursts.flatMap(([, hits]) => hits) : failed).slice(0, 8)
  const iocs = iocsFrom(evidence)
  const topCount = bursts[0]?.[1].length ?? failed.length

  return {
    kind: 'brute_force',
    severity: severityForCount(topCount, 8, 15),
    title: 'Authentication brute force burst',
    evidence,
    iocs,
    recommendations: [
      'Block or rate-limit the source IPs at the firewall or SSH allow list.',
      'Confirm whether any login succeeded after the failed burst.',
      'Reset credentials for targeted accounts and review MFA coverage.',
      'Open or update an alert, add analyst notes, and start the containment checklist.',
    ],
  }
}

function detectPrivilegeEscalation(lines: string[]): LogFinding | null {
  const hits = lines.filter((line) => PRIV_ESC.test(line))
  if (hits.length === 0) return null
  const iocs = iocsFrom(hits)
  return {
    kind: 'privilege_escalation',
    severity: hits.some((line) => /root|sudo|wheel|admin/i.test(line)) ? 'High' : 'Medium',
    title: 'Privilege escalation activity',
    evidence: hits.slice(0, 8),
    iocs,
    recommendations: [
      'Verify the account owner and whether the sudo or root session was approved.',
      'Review commands run after the privilege change and look for persistence.',
      'Disable or lock the account if the activity is unauthorized.',
      'Capture host evidence before reboot or cleanup.',
    ],
  }
}

function detectPortScan(lines: string[]): LogFinding | null {
  const hinted = lines.filter((line) => PORT_SCAN_HINT.test(line))
  const bySource = new Map<string, Set<number>>()
  const evidenceBySource = new Map<string, string[]>()

  for (const line of lines) {
    const ips = extractIps(line)
    const ports = extractDestPorts(line)
    if (ips.length === 0 || ports.length === 0) continue
    const src = ips[0]
    const destPorts = bySource.get(src) ?? new Set<number>()
    for (const port of ports) destPorts.add(port)
    bySource.set(src, destPorts)
    const bucket = evidenceBySource.get(src) ?? []
    bucket.push(line)
    evidenceBySource.set(src, bucket)
  }

  const scanners = [...bySource.entries()].filter(([, ports]) => ports.size >= 8)
  if (scanners.length === 0 && hinted.length === 0) return null

  const evidence =
    scanners.length > 0
      ? scanners.flatMap(([src]) => (evidenceBySource.get(src) ?? []).slice(0, 6))
      : hinted.slice(0, 8)
  const iocs = iocsFrom(evidence.length > 0 ? evidence : lines)
  const portCount = scanners[0]?.[1].size ?? iocs.ports.length

  return {
    kind: 'port_scan',
    severity: portCount >= 20 || hinted.length > 0 ? 'High' : 'Medium',
    title: 'Port sweep or reconnaissance scan',
    evidence: evidence.slice(0, 8),
    iocs,
    recommendations: [
      'Confirm the scan source and whether it is an approved vulnerability scan.',
      'Block the scanner if it is unsolicited and watch for follow-on exploit attempts.',
      'Check exposed services on the targeted hosts and close unused ports.',
      'Record the source IP, targeted ports, and time window in the alert notes.',
    ],
  }
}

function detectSuspiciousOutbound(lines: string[]): LogFinding | null {
  const strong = lines.filter((line) => {
    if (OUTBOUND_HINT.test(line)) return true
    const destPorts = extractDestPorts(line)
    const ips = extractIps(line)
    const dest = ips[1] ?? ips[0]
    const talksToDocNet = Boolean(
      dest && (dest.startsWith('198.51.100.') || dest.startsWith('203.0.113.')),
    )
    return talksToDocNet && destPorts.some((port) => SUSPICIOUS_PORTS.has(port))
  })

  if (strong.length === 0) return null
  const iocs = iocsFrom(strong)
  return {
    kind: 'suspicious_outbound',
    severity: strong.some((line) => /beacon|C2|4444|TXT query/i.test(line)) ? 'High' : 'Medium',
    title: 'Suspicious outbound DNS or beaconing',
    evidence: strong.slice(0, 8),
    iocs,
    recommendations: [
      'Isolate the host if beaconing or C2 traffic is confirmed.',
      'Sinkhole or block the destination IPs and domains at DNS and the firewall.',
      'Collect process, network, and DNS cache evidence from the source host.',
      'Hunt for the same destination across other lab or production assets.',
    ],
  }
}

export function analyzeSecurityLogs(raw: string): LogAnalysis {
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)

  const findings = [
    detectBruteForce(lines),
    detectPrivilegeEscalation(lines),
    detectPortScan(lines),
    detectSuspiciousOutbound(lines),
  ].filter((finding): finding is LogFinding => finding !== null)

  const parsedCount = lines.filter(
    (line) =>
      FAILED_AUTH.test(line) ||
      PRIV_ESC.test(line) ||
      PORT_SCAN_HINT.test(line) ||
      OUTBOUND_HINT.test(line) ||
      extractIps(line).length > 0,
  ).length

  return {
    findings,
    iocs: mergeIocs(findings.map((finding) => finding.iocs).concat(iocsFrom(lines))),
    lineCount: lines.length,
    parsedCount,
  }
}

export function formatAnalysisMarkdown(analysis: LogAnalysis): string {
  const lines = [
    '# Security log triage summary',
    '',
    `Lines reviewed: ${analysis.lineCount}`,
    `Lines with useful fields: ${analysis.parsedCount}`,
    `Findings: ${analysis.findings.length}`,
    '',
    '## Extracted IOCs',
    '',
    `IPs: ${analysis.iocs.ips.join(', ') || 'none'}`,
    `Usernames: ${analysis.iocs.usernames.join(', ') || 'none'}`,
    `Ports: ${analysis.iocs.ports.join(', ') || 'none'}`,
    '',
  ]

  for (const finding of analysis.findings) {
    lines.push(`## ${finding.title} (${finding.severity})`, '')
    lines.push('Evidence:')
    for (const item of finding.evidence) {
      lines.push(`- ${item}`)
    }
    lines.push('', 'Recommended next steps:')
    for (const step of finding.recommendations) {
      lines.push(`- ${step}`)
    }
    lines.push('')
  }

  if (analysis.findings.length === 0) {
    lines.push('No brute force, privilege escalation, port scan, or suspicious outbound patterns were detected.')
  }

  return lines.join('\n')
}
