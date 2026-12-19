import { describe, expect, it } from 'vitest'
import { SAMPLE_AUTH_LOG, SAMPLE_FIREWALL_LOG, SAMPLE_MIXED_LOG, SAMPLE_SYSLOG } from '../data/sampleLogs'
import { analyzeSecurityLogs, formatAnalysisMarkdown } from './logAnalyzer'

describe('analyzeSecurityLogs', () => {
  it('detects an SSH brute force burst and extracts source IPs and usernames', () => {
    const result = analyzeSecurityLogs(SAMPLE_AUTH_LOG)
    const finding = result.findings.find((item) => item.kind === 'brute_force')
    expect(finding).toBeDefined()
    expect(finding?.severity === 'High' || finding?.severity === 'Critical').toBe(true)
    expect(result.iocs.ips).toContain('203.0.113.45')
    expect(result.iocs.usernames).toEqual(expect.arrayContaining(['jboyd', 'admin', 'root']))
    expect(finding?.recommendations.length).toBeGreaterThan(0)
  })

  it('detects privilege escalation from sudo and usermod activity', () => {
    const result = analyzeSecurityLogs(SAMPLE_AUTH_LOG)
    const finding = result.findings.find((item) => item.kind === 'privilege_escalation')
    expect(finding).toBeDefined()
    expect(finding?.evidence.some((line) => line.includes('sudo'))).toBe(true)
    expect(result.findings.some((item) => item.kind === 'port_scan')).toBe(false)
  })

  it('detects a port sweep from firewall logs and extracts ports', () => {
    const result = analyzeSecurityLogs(SAMPLE_FIREWALL_LOG)
    const finding = result.findings.find((item) => item.kind === 'port_scan')
    expect(finding).toBeDefined()
    expect(result.iocs.ips).toContain('203.0.113.12')
    expect(result.iocs.ports).toEqual(expect.arrayContaining([22, 80, 443]))
  })

  it('detects suspicious outbound beaconing', () => {
    const result = analyzeSecurityLogs(SAMPLE_FIREWALL_LOG)
    const finding = result.findings.find((item) => item.kind === 'suspicious_outbound')
    expect(finding).toBeDefined()
    expect(result.iocs.ips).toContain('198.51.100.88')
    expect(result.iocs.ports).toContain(4444)
  })

  it('finds multiple detection types in the mixed sample', () => {
    const result = analyzeSecurityLogs(SAMPLE_MIXED_LOG)
    const kinds = result.findings.map((item) => item.kind)
    expect(kinds).toEqual(
      expect.arrayContaining([
        'brute_force',
        'privilege_escalation',
        'port_scan',
        'suspicious_outbound',
      ]),
    )
    expect(result.lineCount).toBeGreaterThan(10)
  })

  it('returns no findings for quiet log text', () => {
    const result = analyzeSecurityLogs('Dec 18 01:00:00 lab-host systemd: Started Daily apt download.')
    expect(result.findings).toHaveLength(0)
  })

  it('writes a markdown triage summary', () => {
    const markdown = formatAnalysisMarkdown(analyzeSecurityLogs(SAMPLE_SYSLOG))
    expect(markdown).toContain('# Security log triage summary')
    expect(markdown).toContain('Extracted IOCs')
  })
})
