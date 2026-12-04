"""Event IDs worth surfacing in a summary whatever their count.

Most logs are dominated by routine events, so a top-N table hides the rare ones
an analyst actually wants to know about: a single 1102 (log cleared) matters more
than ten thousand 4624s. These are listed in the summary whenever present.
"""

from __future__ import annotations

SECURITY = "Security"
SYSTEM = "System"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"

# (channel, event ID) -> plain-English meaning, in display order.
NOTABLE_EVENTS: dict[tuple[str, int], str] = {
    (SECURITY, 1102): "Security audit log was cleared",
    (SYSTEM, 104): "An event log was cleared",
    (SECURITY, 4720): "User account created",
    (SECURITY, 4728): "Member added to a security-enabled global group",
    (SECURITY, 4732): "Member added to a security-enabled local group",
    (SECURITY, 4756): "Member added to a security-enabled universal group",
    (SECURITY, 4698): "Scheduled task created",
    (SYSTEM, 7045): "New service installed",
    (SECURITY, 4697): "New service installed (Security log)",
    (SECURITY, 4768): "Kerberos TGT requested",
    (SECURITY, 4769): "Kerberos service ticket requested",
    (SECURITY, 4625): "Failed logon",
    (POWERSHELL, 4104): "PowerShell script block logged",
    (SYSMON, 10): "Process opened another process's memory",
}
