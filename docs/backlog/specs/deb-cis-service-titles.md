# DEB-CIS-SERVICE-TITLES: Debian 13 FTP, print and SNMP rule titles name the unit they read

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

From the review of #410 (DEB-CIS-WORDING), "Out of scope, for a possible follow-up only", 2026-12-07. Three more rules overstate what they check in the way DEB-CIS-WORDING's DHCP, telnet and rsh titles did. Debian-only, in the Phase 2 milestone beside P2-CIS-RULES. Blocked by DEB-CIS-WORDING because both change the same file.

## DEB-S02: The rules

In `cmdb/config/rules/debian-13.yml` (DEC-10: our own words, "CIS-aligned"):

- **`ftp-server-not-in-use`**: the title says "No FTP server is running", but the rule reads `vsftpd.service` only. The title names that unit, and the remediation says that another FTP server (for example ProFTPD or Pure-FTPd) is not seen.
- **`cups-not-in-use`**: the title says "No print server is running", but the rule reads `cups.service` only (the remediation already mentions `cups.socket`). The title names the unit, and the remediation says what the rule does not see.
- **`snmp-not-in-use`**: the title says "No SNMP agent is running", but the rule reads `snmpd.service` only. The title names the unit, and the remediation says that another SNMP agent is not seen.
- Nothing else changes: facts, conditions, severities, references and fixtures stay as they are. Each changed rule gets a new rule version through the normal import, and a re-evaluation of those three rules only.

## Test notes

- The Debian rule specs and DEC-10's wording checks pass. A spec pins the three rules' fact, condition and severity, and shows that importing the file over their old text versions and re-evaluates only these three (as DEB-CIS-WORDING's spec does).
- `docs/operations/cis-rules.md` notes the change.

## Open questions

- Do Debian 13's telnet and rsh server packages ship `telnet.socket` and `rsh.socket` at all? If they do not, `telnet-not-in-use` and `rsh-not-in-use` pass on every host through their `absent` branch. Keep them as they are, read another fact (an inetd entry or the installed package), or retire them? The answer may change those two rules in this issue's PR, with the owner's OK.
