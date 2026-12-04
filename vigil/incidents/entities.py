"""The entities a detection can share with another: hosts, accounts, IPs, logon sessions.

Some values are shared by almost everything on a Windows host and would glue
unrelated detections into one giant incident, so they never count as a link:
built-in service accounts (SYSTEM, LOCAL SERVICE, ...), computer accounts
(ending in $), the system logon sessions and loopback addresses.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vigil.models import Detection

# Accounts that run half of Windows. Compared lowercase, without domain.
NOISY_ACCOUNTS = frozenset(
    {"system", "local service", "network service", "anonymous logon", "-", "localsystem"}
)
NOISY_ACCOUNT_PREFIXES = ("dwm-", "umfd-")  # per-session window manager / font driver accounts
# SYSTEM, LOCAL SERVICE and NETWORK SERVICE logon sessions.
SYSTEM_SESSIONS = frozenset({"0x3e7", "0x3e5", "0x3e4"})
LOOPBACK = ("127.", "::1", "0:0:0:0:0:0:0:1", "fe80:", "0.0.0.0")

# A detection naming more accounts than this (a spray against 500 users) links
# only by host and IP; linking every sprayed account would merge everything.
MAX_ACCOUNTS = 10


@dataclass(frozen=True, slots=True)
class Entity:
    kind: str  # "host", "account", "ip" or "session"
    key: str  # normalised value used for matching
    # How it is shown, e.g. "host DC1". Not compared: DC1 and dc1 are one host.
    label: str = field(compare=False)


def entities(detection: Detection) -> set[Entity]:
    found: set[Entity] = set()
    for event in detection.events:
        host = short_host(event.computer)
        shown = event.computer.split(".")[0]
        if host:
            found.add(Entity("host", host, f"host {shown}"))
        if host and event.logon_id and event.logon_id not in SYSTEM_SESSIONS:
            label = f"logon session {event.logon_id} on {shown}"
            found.add(Entity("session", f"{host}|{event.logon_id}", label))
        if event.source_ip and not event.source_ip.startswith(LOOPBACK):
            found.add(Entity("ip", event.source_ip.lower(), f"IP {event.source_ip}"))
    accounts = [u for u in detection.users if not is_noisy_account(u)]
    if len(accounts) <= MAX_ACCOUNTS:
        for account in accounts:
            found.add(Entity("account", account.lower(), f"account {account}"))
    return found


def short_host(computer: str) -> str:
    """'DC1.insecurebank.local' and 'DC1' are the same machine: compare first labels."""
    return computer.split(".")[0].strip().lower()


def is_noisy_account(name: str) -> bool:
    lowered = name.strip().lower()
    return (
        lowered in NOISY_ACCOUNTS
        or lowered.endswith("$")
        or lowered.startswith(NOISY_ACCOUNT_PREFIXES)
    )
