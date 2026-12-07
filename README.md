# Wazuh SOC Lab — Detection, Response & Incident Reports

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.14-1f4e79)
![Sysmon](https://img.shields.io/badge/Telemetry-Sysmon%20%7C%20FIM-5b3c88)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b)
![Platforms](https://img.shields.io/badge/Endpoints-Windows%2010%20%7C%20Ubuntu%2024.04-2e7d32)

A home SOC built to practise the full **SOC analyst loop**: collect endpoint telemetry, simulate attacker activity, detect it with built-in and custom rules, respond automatically, and write incident reports.

**Author:** Imane Aoudacht — Cybersecurity Engineer (ENSA Tangier, 2026) · [Portfolio](https://imane-aoudacht.github.io) · [LinkedIn](https://www.linkedin.com/in/imane-aoudacht-99420a297/)

---

## Key results

| Area | Result |
|---|---|
| Monitoring | 2 Wazuh agents (v4.14.9): Windows 10 + Ubuntu 24.04, enriched with **Sysmon** |
| Event retention | Full archiving enabled (`logall_json`) → every raw event searchable in `wazuh-archives*` |
| Windows account activity | 7 Event IDs detected: **4720, 4722, 4724, 4726, 4732, 4733, 4738** + failed logons **4625** |
| File integrity (FIM) | Real-time modification (rule 550) and deletion (rule 553) detected on both OSes |
| Custom detection | **100100** Guest account enabled (level 12) · **100101** SSH brute force correlation (level 10) |
| Active Response | `firewall-drop` blocked the attacking IP with iptables (INPUT + FORWARD) |
| Reporting | SOC dashboard (3 panels) + **2 incident reports** (findings, 5W1H, recommendations) |

## Architecture

```mermaid
flowchart LR
    subgraph Endpoints["Monitored endpoints (VMware, 192.168.8.0/24)"]
        W["imane-windows<br/>Windows 10 · 192.168.8.130<br/>Wazuh agent · Sysmon · FIM"]
        L["imane-linux<br/>Ubuntu 24.04 · 192.168.8.129<br/>Wazuh agent · Sysmon for Linux · FIM"]
    end
    subgraph Server["Wazuh server · Ubuntu 24.04 · 192.168.8.128"]
        M["Manager<br/>decoders · rules 100100 / 100101<br/>archives (logall_json)"]
        F["Filebeat"]
        I["Indexer<br/>wazuh-alerts-* · wazuh-archives*"]
        D["Dashboard<br/>Discover · SOC dashboard · FIM"]
    end
    W -- events --> M
    L -- events --> M
    M --> F --> I --> D
    M -. "Active Response<br/>firewall-drop" .-> L
    W -. "SSH brute force test" .-> L
```

## What I did

1. **Deployed the Wazuh server** (manager, indexer, dashboard) on Ubuntu 24.04 and enabled full event archiving, so every event can be searched — not only alerts.
2. **Enrolled two agents** and installed **Sysmon** on both (sysmon-modular on Windows, MSTIC `collect-all.xml` on Linux). Added the Sysmon channel to the Windows agent, which does not collect it by default.
3. **Simulated attacker activity** on Windows (account discovery, Guest account activation, new admin account, failed logons) and SSH password guessing against Linux.
4. **Built a SOC dashboard**: failed Windows logons (metric), account changes over time (line, one series per Event ID), failed SSH authentications (table).
5. **Configured real-time FIM** on sensitive folders (`C:\CompanyData`, `/opt/company-data`) and verified modification/deletion alerts.
6. **Wrote two custom rules** → [`rules/local_rules.xml`](rules/local_rules.xml).
7. **Configured Active Response** (`firewall-drop`) on the brute-force rule and troubleshot an agent that was not executing responses.
8. **Wrote two incident reports** → [`incident-reports/`](incident-reports).

## Attack simulation & MITRE ATT&CK mapping

| # | Action (Windows, admin cmd) | Event ID | MITRE ATT&CK | Seen in Wazuh |
|---|---|---|---|---|
| 1 | `whoami`, `net user`, `net localgroup administrateurs` | Sysmon 1 | T1033 · T1087.001 · T1069.001 | Not documented |
| 2 | `net user invité /active:yes` | 4722, 4738 | T1078.001 Default Accounts | ✅ |
| 3 | Change Guest password | 4724, 4738 | T1098 Account Manipulation | ✅ |
| 4 | `net user account1 <pwd> /add` | 4720 | T1136.001 Local Account | ✅ |
| 5 | Add `account1` to Administrators | 4732 | T1098 Account Manipulation | ✅ |
| 6 | Delete `account1` | 4733, 4726 | T1531 Account Access Removal | ✅ |
| 7 | 4 logons with a wrong password | 4625 | T1110 Brute Force | ✅ |
| 8 | SSH password guessing → `imane-linux` | sshd (5760) | T1110.001 Password Guessing | ✅ rule 100101 |

## Custom detection rules

| Rule | Logic | Level | MITRE |
|---|---|---|---|
| **100100** | Child of built-in **60109**; `win.system.eventID = 4722` and target user matches `(?i)^(invité\|guest)$` (PCRE2) | 12 | T1078.001 |
| **100101** | Correlation: built-in **5760** (`sshd: authentication failed`) **3 times** from the **same source IP** within **120 s** | 10 | T1110 |

```xml
<rule id="100101" level="10" frequency="3" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>Multiple SSH login failures observed from the same source IP</description>
  <mitre><id>T1110</id></mitre>
</rule>
```

Full rules: [`rules/local_rules.xml`](rules/local_rules.xml) · Config excerpts: [`config/`](config)

## Active Response & troubleshooting

`firewall-drop` is bound to rule 100101 with `<location>local</location>`, so the block runs on the agent that raised the alert. On the first test, the rule fired but nothing was blocked. I checked the chain link by link:

| Step | Check | Finding |
|---|---|---|
| 1 | Rule 100101 alert in Discover | Present — detection works |
| 2 | Manager `<active-response>` block | Correct |
| 3 | Agent `active-responses.log` | No response executed |
| 4 | Manual block `agent_control -b 192.168.8.130 -f firewall-drop0 -u 002` | Still no block → agent side |
| 5 | Agent `ossec.log` | *"Could not auto-reload agent. Is Active Response enabled?"* after the manager restart |
| 6 | Restart the agent, test again | `firewall-drop` executed, IP dropped in iptables, ping stopped |

**Root cause:** the agent had not reloaded after the manager restart that loaded the Active Response.

> **Honest limitation:** the documented block (01:11:35) was triggered by the manual `agent_control` test after the fix. It proves the agent, script and iptables work; the fully automatic chain *3 SSH failures → rule 100101 → block* is not yet captured end to end. Next step: add a `<timeout>` and record the automatic chain.

## Screenshots

| Agents active | SOC dashboard |
|---|---|
| ![Agents](screenshots/01-agents-active.png) | ![Dashboard](screenshots/02-soc-dashboard.png) |
| **Rule 100100 alert** | **Rule 100101 alert** |
| ![100100](screenshots/07-rule-100100-alert.png) | ![100101](screenshots/09-rule-100101-alert.png) |
| **FIM on Windows** | **FIM on Linux** |
| ![FIM Windows](screenshots/05-fim-windows.png) | ![FIM Linux](screenshots/06-fim-linux.png) |
| **Active Response: host blocked** | **iptables DROP rules** |
| ![Blocked](screenshots/11-host-blocked-alert.png) | ![iptables](screenshots/13-iptables-drop-rules.png) |

## Lessons learned

- **Wazuh rules are a tree.** My first Guest-account rule had no parent (`if_sid`), so it was never evaluated in the Windows branch.
- **Search exact fields, not free text.** Free-text search on "4625" returned 8 ambiguous hits; `data.win.system.eventID: 4625` returned the real failures. In rules, fields are written without the `data.` prefix.
- **Recon is invisible without Sysmon.** `whoami` and `net user` leave no Security-log event; only Sysmon Event ID 1 can show them.
- **Troubleshoot link by link**: alert → manager config → agent logs → manual test.

## Repository structure

```
├── rules/local_rules.xml              # Custom rules 100100 and 100101
├── config/                            # Manager, Filebeat and agent config excerpts
├── incident-reports/                  # IR-001 SSH brute force, IR-002 Guest account
├── screenshots/                       # Evidence from the lab
└── report/                            # Full 29-page project report (French)
```

📄 **Full report (French, 29 pages):** [`report/Rapport_SOC_Wazuh_Imane_Aoudacht_FR.pdf`](report/Rapport_SOC_Wazuh_Imane_Aoudacht_FR.pdf)

## Lab context

Isolated home lab on VMware Workstation. All attack activity was generated by me for testing; passwords in screenshots are masked. Built by following a 7-part Wazuh SOC analyst series and reproduced, debugged and documented in my own environment.
