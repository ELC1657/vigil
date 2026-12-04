# Vigil

An offline Windows attack-log hunter. Load `.evtx` files, run detection rules over
them, map every hit to MITRE ATT&CK, group related hits into incidents and explore
them in a terminal UI: a small SIEM for log files on disk.

> **Status: work in progress.** EVTX parsing, the rule engine, 16 built-in rules
> their validation against public attack samples and incident grouping are done.
> The TUI and reports are next; the full README (architecture, screenshots,
> limitations) comes with them.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/ELC1657/vigil.git && cd vigil
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick start

```bash
python scripts/get_samples.py                 # public attack samples into samples/ (not committed)
vigil scan samples/EVTX-ATTACK-SAMPLES        # parse, detect, summarise
vigil scan samples/ -s high --json out.json   # only high/critical, also as JSON
vigil scan samples/ --timelines               # also print each incident's timeline
vigil rules                                   # list loaded rules
pytest                                        # tests (most run without the samples)
python scripts/validate_samples.py --check    # rebuild docs/VALIDATION.md
```

`vigil scan` prints an overview, the channels and hosts seen, the most common
event IDs, a **notable events** table (event IDs such as 1102, 4720, 7045 or
Sysmon 10 that are always listed when present, whatever their count), the
detections and the incidents.

**Detections** are one row per rule hit, with a **Details** column holding the
key evidence: the process that opened LSASS, the service name and command, the
Run key and value, the scheduled task name, Office parent -> child process, the
group a member was added to. Long values are shortened in the table (paths keep
their last two parts); `--json` always has the full text. Two clean-ups happen
before anything is shown:

- **Duplicates are merged.** Hits of the same single-event rule on the same
  host, for the same accounts and process, less than 60 seconds apart become one
  detection with an event count (Mimikatz asking for three replication rights in
  one second is one DCSync). The same record found in two files is counted once.
- **Redundant hits are suppressed.** A rule can declare `suppresses:` (below), so
  a service installed with a `cmd.exe /c` command is reported once, as the high
  rule, not also as the low "service installed" rule.

**Incidents** group detections into one story. Two detections are linked when
they share a host, an account, a source IP or a logon session and the later one
starts within the incident window (`--incident-window`, default `1h`) of the
earlier one ending. Links chain, so a password spray against a DC, a new admin
account and a cleared log become one incident even though no single value ties
the first step to the last. Logon sessions (same host and logon ID) link with a
12 hour window, because one session can last that long.

Values that nearly every detection shares are never used as links: SYSTEM,
LOCAL SERVICE, NETWORK SERVICE, computer accounts (`NAME$`), the system logon
sessions, loopback addresses, and the account list of a detection naming more
than 10 accounts (a spray against 500 users would otherwise join everything).

Incident severity is the highest detection severity, raised one level (marked
`↑`) when the incident covers 3 or more ATT&CK tactics. Only each rule's
primary tactic counts (the first tactic of its first technique), so one rule
mapped to three tactics is not mistaken for a three-stage attack. This is also
how context reaches low-severity rules: a cleared log on its own stays a low
incident, while the same log clear after a DCSync sits inside a critical one.

The incidents table lists incidents of two or more detections; single
detections are already in the detections table, and all incidents are in the
JSON, each with its detection IDs, the links that joined them and a timeline.
`--min-severity` filters incidents by incident severity.

## Test data

[sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES):
about 280 `.evtx` files recorded while running real attack techniques, organised by
ATT&CK tactic. `scripts/get_samples.py` downloads it into `samples/`, which is
git-ignored: the datasets are third-party content and are never committed here.

[OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) is not supported
yet. It ships its recordings as JSON exports (in zip files) rather than `.evtx`, so it
needs its own reader that feeds the same internal event model. That could be added
later.

## How rules work

Each rule is one YAML file. The built-in rules are in
[`vigil/rules/builtin/`](vigil/rules/builtin/); add your own with
`--rules <file-or-folder>`.

```yaml
id: kerberoasting-rc4                  # unique, lowercase, matches the file name
title: Kerberoasting (RC4 service ticket requested)
description: >
  Why this matters and what the attacker is doing.
severity: high                         # low | medium | high | critical
attack:
  - technique: T1558.003
    name: "Steal or Forge Kerberos Tickets: Kerberoasting"
    tactic: credential-access          # one tactic or a list
logic:
  type: single                         # single | threshold
  match:                               # every condition must hold (AND)
    channel: Security
    event_id: 4769
    TicketEncryptionType: "0x17"
    Status: "0x0"
  exclude:                             # if any block matches, the event is dropped (NOT)
    - ServiceName|startswith: krbtgt
    - ServiceName|endswith: "$"
details: '{ServiceName} requested by {target_user} from {source_ip}'  # optional, see below
false_positives:
  - When this fires for benign reasons.
references:
  - https://attack.mitre.org/techniques/T1558/003/
```

**Fields** are either Vigil's normalised names, which are the same for every log
source (`subject_user`, `target_user`, `source_ip`, `logon_type`, `logon_id`,
`process`, `parent_process`, `command_line`, `event_id`, `channel`, `computer`, ...),
or any raw EventData name from the event itself (`TicketEncryptionType`,
`GrantedAccess`, `ScriptBlockText`, ...).

**Modifiers:** `field: value` (equals), `field|contains`, `field|startswith`,
`field|endswith`, `field|re` (regular expression), `field|exists: true/false`.
A list of values means "any of these". All comparisons are case-insensitive.

`match` can also be a **list of blocks**; the event matches if any one block
matches. Use it when the same thing is logged in different shapes:

```yaml
  match:
    - channel: System
      event_id: 7045
      ImagePath|contains: [cmd.exe, "%comspec%"]
    - channel: Security
      event_id: 4697
      ServiceFileName|contains: [cmd.exe, "%comspec%"]
```

**Threshold rules** fire when enough matching events share a key within a time window:

```yaml
logic:
  type: threshold
  match:
    event_id: [4625, 4771]
  group_by: source_ip                  # one field or a list
  distinct: target_user                # optional: count distinct values, not events
  threshold: 5
  window: 5m                           # 30s, 5m, 2h, 1d
```

A burst that keeps going is reported as one detection, not one per extra event.

**Sequence rules** fire when one event is followed by another for the same
entity within a window. `join` maps a field of the first event to a field of the
second, because Windows names the same thing differently in related events:

```yaml
logic:
  type: sequence
  first:
    match: {channel: Security, event_id: 4720}         # account created
  then:
    match: {channel: Security, event_id: [4728, 4732, 4756], TargetSid: S-1-5-32-544}
  join:
    TargetSid: MemberSid                               # the new account is the member added
  window: 24h
```

Events are sorted by time before threshold and sequence rules are evaluated, so
files from several hosts can be loaded in any order.

**Details** is a template for the Details column. `{field}` inserts a field;
`{A|B}` uses B when A is missing or `-`; `{A|"text"}` falls back to literal text.
In sequence rules, prefix fields with `first.` or `then.`. Threshold rules without
a template get an automatic summary such as `source_ip=10.0.0.5: 12 target_user (...)`.

```yaml
# three examples from the built-in rules (one details line per rule)
details: '{ServiceName}: {ImagePath|ServiceFileName}'
details: '{subject_user} -> network as {TargetOutboundUserName|"(not logged)"}'
details: '{first.TargetUserName} created by {first.subject_user}, added to {then.TargetUserName}'
```

**Suppresses** lists rules that this rule makes redundant. When this rule fires
on every event of a detection of a listed rule, that detection is dropped. The
listed rules must exist and a rule cannot suppress itself.

```yaml
id: service-installed-suspicious-command
suppresses: [service-installed]
```
Rule files are validated strictly: an unknown key, bad modifier or invalid regex
stops the scan with the file name and the problem, rather than silently disabling
the rule. Run `vigil rules --rules my-rules/` to check your own rules.

## Built-in rules

| Rule | ATT&CK | Severity | What it looks for |
|---|---|---|---|
| `password-spraying` | T1110.003 | high | ≥5 distinct accounts failing from one IP in 5 min (4625, 4771, failed 4768) |
| `brute-force-single-account` | T1110.001 | medium | ≥10 failures for one account from one IP in 5 min |
| `kerberoasting-rc4` | T1558.003 | high | 4769 with RC4 (0x17), excluding krbtgt and computer accounts |
| `asrep-roasting` | T1558.004 | high | 4768 with pre-authentication type 0 |
| `pass-the-hash-seclogo` | T1550.002 | medium | 4624 logon type 9 via seclogo (also matches `runas /netonly`) |
| `account-created-added-to-privileged-group` | T1136, T1098 | high | 4720, then the same SID added to a privileged group within 24 h (sequence) |
| `privileged-group-member-added` | T1098 | medium | 4728/4732/4756 into Administrators, Domain Admins, Backup Operators, ... |
| `event-log-cleared` | T1070.001 | low | Security 1102 or System 104 (low alone; context raises it) |
| `scheduled-task-created` | T1053.005 | low | 4698 |
| `service-installed` | T1543.003 | low | 7045 or 4697 |
| `service-installed-suspicious-command` | T1543.003, T1569.002 | high | New service running cmd, PowerShell, a LOLBin, a named pipe or a user-writable path |
| `suspicious-powershell-scriptblock` | T1059.001 | medium | 4104 with IEX, downloads, Base64/Gzip loaders, MiniDumpWriteDump, AMSI bypass, obfuscation |
| `lsass-memory-access` | T1003.001 | high | Sysmon 10 on lsass.exe with memory-read access rights, system processes excluded by path |
| `dcsync` | T1003.006 | critical | 4662 with directory-replication GUIDs by a non-computer account |
| `office-spawning-shell` | T1566.001, T1204.002 | high | Office app starting a shell or LOLBin (Sysmon 1 or 4688) |
| `run-key-persistence` | T1547.001 | medium | Sysmon 13 on Run / RunOnce / RunOnceEx / Policies\Explorer\Run |

"Low" rules record activity that is normal on its own but meaningful next to
other detections; incidents are where they are weighed (see Quick start).

## Validation

Every rule has unit tests with events that must and must not match. The rules
are also run against EVTX-ATTACK-SAMPLES and compared with a hand-reviewed list
of what each rule should and should not fire on:
[docs/VALIDATION.md](docs/VALIDATION.md) shows, per rule, the files it fires on,
the samples where it should fire but doesn't and why, and the known false
positives. In short: 12 of 16 rules fire on the samples; the other four
(Kerberoasting, AS-REP roasting, single-account brute force, new admin account)
have no matching events in the dataset and are covered by unit tests only.

## License

MIT, see [LICENSE](LICENSE).
