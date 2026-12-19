# SecOps & Risk Posture Workbench

I built this workbench as a hands-on lab for the day-to-day work I want to keep practicing: alert triage, log review, CVE prioritization, NIST control tracking, and POA&M reporting. I am a computer science, IT, and networking student, and I wanted one project that shows both the technical side of security operations and the program side of risk tracking.

The app runs in the browser. I can filter a synthetic alert queue, paste logs into the analyzer, score CVEs, update control status, and export a status brief. The Python and Bash scripts in `scripts/` do the same kind of review from the command line.

All hosts, users, and IP addresses in this repo are synthetic. I use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private lab ranges such as `10.10.0.0/16`.

**Live demo:** [https://jalen-vita.github.io/secops-risk-workbench/](https://jalen-vita.github.io/secops-risk-workbench/)

## Workbench overview

| Area | What I can do there |
| --- | --- |
| Overview and readiness | See live KPI cards for open critical and high alerts, CVE remediation progress, NIST readiness, open POA&M items, and overdue milestones. Export a Markdown or CSV status brief. |
| Alert and log triage | Search and filter the alert queue, update status, write analyst notes, and work a containment checklist. Paste logs or load one of four sample buttons to detect brute force, privilege escalation, port scans, and suspicious outbound traffic. |
| CVE prioritization | Rank synthetic findings with CVSS, asset criticality, and internet-facing versus internal exposure. Filter by status and priority, set an owner and target date, and add an item to the POA&M register. |
| NIST CSF 2.0 checklist | Mark controls across Govern, Identify, Protect, Detect, Respond, and Recover as Implemented, Partial, or Planned. Evidence notes and the readiness score stay in localStorage. |
| POA&M tracker | Track risk ID, weakness, severity, owner, milestones, target date, and status. Add new items and export CSV or Markdown briefs. |

## Core skills this project covers

Cybersecurity and INFOSEC:

- Security alert triage with severity, MITRE ATT&CK tactic tags, and a status workflow
- Auth, firewall, and syslog review with IOC extraction
- Containment checklists for brute force, privilege escalation, beaconing, scans, config changes, and phishing
- Vulnerability scoring that combines CVSS, asset value, and network exposure
- Read-only host baseline checks for OS, listening ports, SSH, and firewall visibility

Program and risk analysis:

- NIST CSF 2.0 control tracking and a live readiness percentage
- POA&M register work with owners, milestones, dates, and overdue tracking
- Executive status briefs in Markdown and CSV
- Incident response notes that connect technical findings to follow-up risk items

## Architecture

```mermaid
flowchart LR
  UI[React workbench UI] --> Dash[Overview dashboard]
  UI --> Alerts[Alert triage]
  UI --> CVE[CVE board]
  UI --> NIST[NIST checklist]
  UI --> POAM[POA&M tracker]
  Alerts --> Analyzer[Log analyzer]
  Dash --> Export[Status brief export]
  POAM --> Export
  Analyzer --> IOCs[IOC and finding summary]
  Scripts[Python and Bash scripts] --> CLI[CLI triage and baseline audit]
  UI --> Store[localStorage]
```

The UI is a Vite, React, and TypeScript app with hash routing so it can sit on GitHub Pages. Shared TypeScript helpers handle log detection, CVE scoring, NIST readiness, POA&M state, and exports. Vitest covers those helpers. The CLI scripts stay separate so I can run them without starting the web app.

## Local setup

I use Node.js 22 and Python 3.

```bash
npm ci
npm test
npm run dev
```

Then I open the local Vite URL and use the hash routes, starting at `#/`.

To make a production build:

```bash
npm run build
npm run preview
```

## Script usage

Parse the sample auth log and print a Markdown triage summary:

```bash
python3 scripts/parse_security_logs.py scripts/samples/sample_auth.log
```

Write JSON or save the summary to a file:

```bash
python3 scripts/parse_security_logs.py scripts/samples/sample_auth.log --format json
python3 scripts/parse_security_logs.py scripts/samples/sample_auth.log --output triage-summary.md
```

Run the read-only baseline audit:

```bash
bash scripts/baseline_audit.sh
```

The audit does not need root. If a file or firewall tool is not readable, it says so and still exits 0.

## GitHub Pages

The Vite config uses `base: './'` and the app uses hash routing, so the built files work at:

https://jalen-vita.github.io/secops-risk-workbench/

To publish from this repo:

1. Push the project to `main`.
2. In the GitHub repo settings, open Pages and set the source to GitHub Actions.
3. The `Deploy GitHub Pages` workflow builds the app and publishes `dist`.
4. After the workflow finishes, I open the Pages URL and confirm the hash routes still load.

The CI workflow runs `npm ci`, `npm test`, `npm run build`, and the sample log parser on every push and pull request.

## About me

I am Jalen Boyd, a computer science, IT, and networking student. I like projects where I can practice both the technical checks and the follow-through: reading logs, ranking risk, writing down owners and dates, and explaining the current posture in a short brief. This workbench is my lab for that loop. I keep the data synthetic so I can share the project without putting real systems or people in the notes.
