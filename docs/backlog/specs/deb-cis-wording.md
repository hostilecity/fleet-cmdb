# DEB-CIS-WORDING: Precise wording for five Debian 13 CIS-aligned rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Found by the UB-CIS builder in #395 ("Needs the owner's OK", item 8) and recommended there as a separate, Debian-only PR (review of #395, item 8), so that #395 keeps every Debian rule unchanged. It is in the Phase 2 milestone, beside the Debian starter set (P2-CIS-RULES).

## DEB-S01: The rules

In `server/config/rules/debian-13.yml` (DEC-10: our own words, "CIS-aligned"):

- **`ssh-x11-forwarding-off` and `ssh-tcp-forwarding-off`**: the remediations say "(or DisableForwarding yes)", but `sshd -T` still reports `X11Forwarding` and `AllowTcpForwarding` as set when only `DisableForwarding` is, so that alone does not make the rules pass. The remediation names the setting the rule reads, and says that `DisableForwarding yes` does not change what `sshd -T` reports for it.
- **`dhcp-server-not-in-use`, `telnet-not-in-use` and `rsh-not-in-use`**: the titles say "No DHCP / telnet / rsh server is running", but each rule reads one unit (`isc-dhcp-server.service`, `telnet.socket`, `rsh.socket`). The titles name that unit (the Ubuntu set's titles say "a socket unit" and name the unit only in the remediation), and the remediations say what the rule does not see (another DHCP server, a telnet server started by inetd).
- Nothing else changes: facts, conditions, severities, references and fixtures stay as they are. Each changed rule gets a new rule version through the normal import, and a re-evaluation of those five rules only.

## Test notes

- The Debian rule specs and DEC-10's wording checks pass. A spec pins the five rules' fact, condition and severity, and shows that importing the file over their old text versions and re-evaluates only these five. That no other Debian rule changes is a property of this change's diff, checked in review (review of #410): it is not pinned against a frozen copy of the file.
- `docs/operations/cis-rules.md` notes the change.

## Open questions

None.
