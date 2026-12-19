# Incident response playbook

I wrote this playbook as a plain-language guide for the lab workbench. It covers triage, containment, escalation, and the review I do after the incident is quiet. The hosts and addresses in the workbench are synthetic. The steps still match the way I would handle a real alert.

## 1. Triage

When a new alert lands, I start with the facts I can confirm quickly.

1. Read the alert title, severity, MITRE ATT&CK tactic, source IP, destination IP, and asset name.
2. Check whether the same source or asset already has an open alert.
3. Pull the matching auth, firewall, or syslog lines and run them through the log analyzer.
4. Write down the IOCs I can extract: IPs, usernames, and ports.
5. Decide if the activity is expected, suspicious, or confirmed malicious.
6. Move the alert from New to Triaging and add a short note with what I checked.

Questions I ask during triage:

- Did a login succeed after a brute force burst?
- Did a user or service account gain root or sudo without a change ticket?
- Is the port scan from an approved scanner or from an unknown source?
- Is the outbound traffic a normal update check or a repeated beacon?
- Is the asset internet-facing or only reachable on the lab network?

Severity guide I use:

- Critical: active compromise, successful brute force, or a high-value internet-facing asset under attack.
- High: privilege escalation, beaconing, or an unauthorized control change.
- Medium: reconnaissance, phishing attempts, or failed attacks that are still noisy.
- Low: explained failures or leftover noise after the user confirms the activity.

## 2. Containment

I contain first when the activity can still spread or when credentials may already be stolen. I do not wait for a perfect root cause if the host is still talking to a suspicious destination.

Common containment steps:

- Block the source IP at the firewall or SSH allow list.
- Isolate a workstation or server from the lab network if beaconing is confirmed.
- Disable or lock an account that was used for unauthorized privilege escalation.
- Reset passwords and confirm MFA for targeted users.
- Revert an unauthorized firewall or system change to the last known baseline.
- Preserve logs, process lists, and ticket notes before I clean anything up.

I use the containment checklist on each alert so the work is visible. I only move an alert to Contained after the immediate risk is reduced and the evidence is saved.

## 3. Escalation

I escalate when I cannot contain the issue alone, when a critical asset is involved, or when the activity looks like a wider incident.

Escalate right away if:

- A critical or internet-facing asset shows successful unauthorized access.
- More than one host is beaconing to the same destination.
- A privileged account was used and the owner cannot explain the session.
- Data exposure or a control failure needs a program decision.
- The POA&M item tied to the weakness is already overdue.

When I escalate, I send a short brief:

- What happened and when I first saw it
- Which assets and IPs are involved
- What I already contained
- What I still need from the owner or lead
- The current alert status and open questions

I keep the language factual. I do not guess at attribution.

## 4. Eradication and recovery

After containment, I remove the cause and bring the service back in a known-good state.

1. Patch or remove the vulnerable package if a CVE is part of the incident.
2. Rebuild or restore the host if I cannot trust the running system.
3. Rotate credentials and keys that were exposed.
4. Confirm monitoring is still collecting logs from the asset.
5. Watch the host for repeat activity before I close the alert.

If the fix will take longer than the current window, I add or update a POA&M item with an owner, milestones, and a target date.

## 5. Post-incident review

I close the loop after the alert is Closed. The review does not need to be long, but it does need to be honest.

I capture:

- Timeline from first alert to containment and close
- Root cause or the best explanation I can support
- What detection worked and what I missed
- Control gaps against the NIST CSF checklist
- Follow-up POA&M items, owners, and dates
- Playbook changes I want before the next event

I also update the status brief so the open risk picture matches the current register. If a control moved from Planned to Partial or Implemented, I write the evidence note on the NIST page.

## 6. Quick reference

| Stage | Goal | Workbench place |
| --- | --- | --- |
| Triage | Confirm facts and IOCs | Alert queue and log analyzer |
| Containment | Stop spread and save evidence | Alert checklist and notes |
| Escalation | Get the right owner involved | Status brief and POA&M |
| Recovery | Restore a trusted service | CVE board and POA&M |
| Review | Improve detection and controls | NIST checklist and playbook notes |
