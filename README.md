# ir-writeups

Incident Response write-ups from home lab exercises — documenting the full IR cycle from alert triage to lessons learned.

> Each write-up follows a real SOC workflow: alert → triage → investigation → containment → root cause → lessons learned.

---

## Write-ups

| ID | Title | Severity | MITRE Techniques |
|----|-------|----------|-----------------|
| [IR-2024-001](./IR-2024-001-LSASS-Credential-Dumping.md) | Credential Dumping via LSASS Memory Access | Critical | T1003.001, T1566.001, T1105 |

---

## Lab Environment

- **SIEM:** Wazuh
- **Endpoint telemetry:** Sysmon (SwiftOnSecurity config)
- **OS:** Windows 10 VM (VirtualBox)
- **Detection rules:** [sigma-wazuh-converter](https://github.com/jeamf/sigma-wazuh-converter)
- **Threat Intelligence:** AlienVault OTX

---

## Write-up Structure

Each write-up follows this format:

1. **Executive Summary** — what happened, impact, outcome
2. **Timeline** — chronological sequence of events
3. **Alert Triage** — raw alert, initial assessment
4. **Investigation** — process tree, file activity, network activity
5. **Containment** — actions taken and timeline
6. **Root Cause Analysis** — how the attacker got in
7. **Lessons Learned** — what worked, what didn't, new detections
8. **IOCs** — indicators of compromise
9. **MITRE ATT&CK Mapping** — full technique coverage

---

## Author

**Jean Fogaça** — Cybersecurity Analyst | SOC · SIEM · Incident Response  
[linkedin.com/in/jean-fogaca](https://linkedin.com/in/jean-fogaca) | [github.com/jeamf](https://github.com/jeamf)
