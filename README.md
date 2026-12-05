# Vigil

An offline Windows attack-log hunter for the terminal. Point it at `.evtx` files
and it runs detection rules over every event, maps each hit to MITRE ATT&CK,
links related hits into incidents and lets you investigate them in a keyboard-driven
UI, or writes a Markdown/HTML report.

![Vigil: loading attack samples, the dashboard, an incident timeline, ATT&CK coverage and a search](docs/demo.gif)

## Why

Triage of a Windows machine often starts with a folder of exported event logs and
no SIEM to load them into. Event Viewer shows one event at a time; the questions an
analyst actually has are "what happened, on which host, as which account, in what
order, and how sure are we?". Vigil answers those offline, from the files alone:

- **Detections with evidence.** Each hit says what matched and why, with the key
  fields (the process that opened LSASS, the service command line, the Run key)
  and the raw events behind it.
- **Incidents, not alert lists.** Detections of different rules that share a host,
  account, source IP or logon session within an hour become one incident with a
  timeline, a severity that explains itself, and the links that joined it.
- **Honest rules.** Every rule is a readable YAML file with its ATT&CK mapping and
  false-positive notes, and every rule is checked against public attack recordings:
  [docs/VALIDATION.md](docs/VALIDATION.md) lists what fires, what is a false
  positive and what is missed, with the reason for each.
- **Community rules too.** `--sigma` runs [SigmaHQ](https://github.com/SigmaHQ/sigma)
  rules next to the built-in ones (2,228 of the 2,427 Windows rules load with the
  default stable and test statuses), always marked as Sigma, with the ones it cannot
  run listed and explained instead of silently dropped.
- **Tunable, never silent.** An allowlist suppresses known-benign hits by rule and
  by host, account, process or command line, and every suppressed hit is still
  listed with the entry that matched it.

## Install

Requires Python 3.11 or newer.

```bash
git clone https://github.com/ELC1657/vigil.git && cd vigil
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick start

The test data is [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
about 280 `.evtx` files recorded while running real attack techniques. It is
downloaded into `samples/`, which is git-ignored: third-party data is never
committed here.

```bash
python scripts/get_samples.py                                   # download the samples
vigil tui samples/EVTX-ATTACK-SAMPLES                           # the interactive UI
vigil scan samples/EVTX-ATTACK-SAMPLES                          # headless summary, detections, incidents
vigil scan samples/EVTX-ATTACK-SAMPLES -s high --json out.json  # high and critical only, plus JSON
vigil report samples/EVTX-ATTACK-SAMPLES -o report.md           # Markdown report
vigil report samples/EVTX-ATTACK-SAMPLES --html -o report.html  # self-contained HTML report
vigil rules                                                     # list the loaded rules
```

On the samples: 278 files, 37,364 events, 55 detections and 8 incidents, in about
a second.

With the SigmaHQ Windows rules as well (see [Sigma rules](#sigma-rules)):

```bash
python scripts/get_samples.py --sigma                                         # also SigmaHQ, pinned commit
vigil rules --sigma samples/sigma/rules/windows                               # what loads, what is skipped and why
vigil tui samples/EVTX-ATTACK-SAMPLES --sigma samples/sigma/rules/windows     # built-in + 2,228 Sigma rules
vigil scan samples/EVTX-ATTACK-SAMPLES --no-builtin --sigma samples/sigma/rules/windows  # Sigma only
```

## The terminal UI

![The dashboard](docs/dashboard.png)

`vigil tui [path]` opens a load screen: type a path or pick a file or folder in the
tree. Parsing runs in a worker thread with a progress bar, so the UI stays
responsive on large log sets. Enter then opens five tabs:

| Key | Tab | What it shows |
|---|---|---|
| `1` | Dashboard | Detection counts by severity, top ATT&CK techniques, hosts and accounts, the scan overview and the worst incidents |
| `2` | Detections | The detection table. Filter it, sort it, Enter for the detail: description, why it matched, evidence, false-positive notes and every event as raw JSON |
| `3` | Incidents | The incident list and the selected incident's story, severity reasoning, links and timeline. Enter on a timeline row opens that detection at that event |
| `4` | ATT&CK | One column per tactic the rules cover, coloured by the worst severity seen and dimmed when covered but not seen. Enter lists the technique's detections |
| `5` | Search | Searches **every** event, not only detections. Enter shows the fields and the raw record |

![An incident and its timeline](docs/incident.png)

### Keys

| Where | Key | Action |
|---|---|---|
| Everywhere | `1`-`5` | Switch tab |
| | `/` | Jump to search |
| | `o` | Open other logs |
| | `t` | Cycle the dark themes |
| | `?` | Help with every key |
| | `q` | Quit |
| Text boxes | `Esc` | Back to the table under the box |
| Load screen | `Enter` / `Ctrl+R` | Scan the path; Enter again opens the dashboard |
| Detections | `f` | Filter: `sev:high rule:lsass host:pc04 tech:T1003 tactic:persistence user:admin -host:dc01 source:sigma` |
| | `s` / `r` | Cycle the sort column / reverse it (or click a header) |
| | `Enter` | Detection detail |
| Detection detail | `n` / `p` | Next / previous event |
| | `g` / `G` | Top / bottom |
| Incidents | `←` / `→` | Incident list / timeline |
| ATT&CK | `←` / `→`, `↑` / `↓` | Tactic, technique |
| Search | | `event_id:4625 user:admin`, `host:dc01 -user:system`, `cmd:"-enc"`, a raw field such as `GrantedAccess:0x1410`, or bare words |

![ATT&CK coverage](docs/attack.png)

## Headless scan and reports

`vigil scan` prints an overview (files, events, time range, hosts, channels, the
most common event IDs), a **notable events** table (IDs such as 1102, 4720, 7045 or
Sysmon 10, always listed when present), the detections and the incidents.
`--timelines` adds each incident's timeline; `--json FILE` writes everything,
with an ID per detection and incident.

`vigil report PATH -o report.md` writes the same content as a document: summary,
every incident with its story, links and timeline, the detection table with
details, ATT&CK techniques seen against those covered, and the limitations below.
`--html` (or an `.html` file name) writes a single self-contained HTML file in the
UI's dark style, with no scripts or external assets, which also prints cleanly on
white paper. Both take `--min-severity`, `--incident-window`, `--rules`, `--sigma`
and `--allowlist` (and so does `vigil tui`, except `--min-severity`).

### Allowlist

`--allowlist FILE` suppresses known-benign hits: the backup agent that reinstalls
its service, the helpdesk jump host that runs ProcDump, the patch tool's scheduled
tasks. Each entry names the rules it applies to (rule id, Sigma UUID or title, or
`*`) and can narrow them with event conditions in the same `match`/`exclude`
syntax as [rules](#how-rules-work), plus two short names: `host` (the computer)
and `account` (the acting or the target account).

```yaml
allow:
  - name: helpdesk-procdump
    reason: Support collects lsass dumps for Microsoft cases, only from the IT jump host.
    rules: [lsass-memory-access]
    match:
      host: ITJUMP01.corp.example
      process|endswith: \Sysinternals\procdump64.exe
```

Suppressed hits are **never dropped**. They leave the detections and incidents but
are counted and listed separately as *suppressed by allowlist*, each next to the
entry and reason that matched: in the terminal output, `--json`
(`suppressed_by_allowlist`), both reports and the UI dashboard. A detection is
suppressed only when every one of its events matches; if only some do, it is kept
and its "why it matched" text says how many did. Entries naming no loaded rule are
reported, since that is usually a typo, and an invalid file stops the scan with
exit code 2. [docs/allowlist.example.yml](docs/allowlist.example.yml) documents
every key and includes one entry for the sample datasets (the lab host whose logs
were cleared before each recording).

### Detections

One row per rule hit, with a **Details** column holding the key evidence. Three
clean-ups happen before anything is shown:

- **Duplicates are merged.** Hits of the same single-event rule on the same host,
  for the same accounts and process, less than 60 seconds apart become one detection
  (Mimikatz asking for three replication rights in one second is one DCSync).
- **Redundant hits are suppressed.** A rule can declare that it makes another rule
  redundant, so a service installed with a `cmd.exe /c` command is reported once,
  as the high rule, not also as the low "service installed" rule.
- **Repeats are grouped.** When a rule fires again on the same host for the same
  accounts, each time within an hour of the last, the hits are one row with a hit
  count and first/last seen times.

### Incidents

An incident groups detections of **at least two different rules**. Two detections
are linked when they share a host, an account, a source IP or a logon session and
the later one starts within the incident window (`--incident-window`, default `1h`)
of the earlier one ending. Links chain, so a password spray against a DC, a new
admin account and a cleared log become one incident even though no single value
ties the first step to the last. Logon sessions link across 12 hours, because one
session can last that long. Values that nearly everything shares are never links:
SYSTEM and the other service accounts, computer accounts (`NAME$`), system logon
sessions, loopback addresses, and the account list of a detection naming more than
10 accounts.

**Severity** is the highest detection severity, raised one level (`↑`) when the
incident covers 3 or more ATT&CK tactics. Only each rule's primary tactic counts,
so one rule mapped to three tactics is not mistaken for a three-stage attack. This
is how context reaches low-severity rules: a cleared log on its own stays low,
while a log clear after a DCSync sits inside a critical incident.

**Log clears depend on their order.** An attacker clears logs *after* acting, to
cover their tracks. A rule marked `covers_tracks` (the built-in `event-log-cleared`)
is therefore weighed by where it falls:

- **After** other detections in the incident, it counts normally and can raise the
  severity, and the reasoning says "after the activity (covering tracks)".
- **Only before** all of them, it is still linked, but marked *preceding activity*
  in the story and timeline, and does not count toward the 3-tactic raise. In the
  sample datasets this is the common case: researchers cleared the log before
  recording each attack.

**Incident IDs are stable**: `INC-YYYYMMDD-HHMMSS`, from the UTC time of the
incident's first detection, with `-2`, `-3` added when two incidents start in the
same second. Incidents are listed by first-seen time. The same logs and rules give
the same IDs on every run, so an ID in a report or a ticket can be found again.

## How rules work

Each rule is one YAML file. The built-in rules are in
[`vigil/rules/builtin/`](vigil/rules/builtin/); add your own with
`--rules <file-or-folder>` (repeatable), and leave the built-in ones out with
`--no-builtin`.

```yaml
id: kerberoasting-rc4                  # unique, lowercase, matches the file name
title: Kerberoasting (RC4 service ticket requested)
description: >
  Why this matters and what the attacker is doing.
severity: high                         # low | medium | high | critical
attack:
  - technique: T1558.003
    name: "Steal or Forge Kerberos Tickets: Kerberoasting"
    tactic: credential-access          # one tactic or a list; the first is the primary one
logic:
  type: single                         # single | threshold | sequence
  match:                               # every condition must hold (AND)
    channel: Security
    event_id: 4769
    TicketEncryptionType: "0x17"
    Status: "0x0"
  exclude:                             # if any block matches, the event is dropped (NOT)
    - ServiceName|startswith: krbtgt
    - ServiceName|endswith: "$"
details: '{ServiceName} requested by {target_user} from {source_ip}'
false_positives:
  - When this fires for benign reasons.
references:
  - https://attack.mitre.org/techniques/T1558/003/
```

**Fields** are Vigil's normalised names, the same for every log source
(`subject_user`, `target_user`, `source_ip`, `logon_type`, `logon_id`, `process`,
`parent_process`, `command_line`, `event_id`, `channel`, `computer`, ...), or any
raw EventData name from the event itself (`TicketEncryptionType`, `GrantedAccess`,
`ScriptBlockText`, ...).

**Modifiers:** `field: value` (equals), `field|contains`, `field|startswith`,
`field|endswith`, `field|re` (regular expression), `field|exists: true/false`.
A list of values means "any of these". All comparisons are case-insensitive.
`match` can also be a list of blocks, matching if any block matches, for the same
thing logged in different shapes (a service in System 7045 or Security 4697).

**Threshold rules** fire when enough matching events share a key within a window.
A burst that keeps going is one detection, not one per extra event:

```yaml
logic:
  type: threshold
  match: {channel: Security, event_id: [4625, 4771]}
  group_by: source_ip                  # one field or a list
  distinct: target_user                # optional: count distinct values, not events
  threshold: 5
  window: 5m                           # 30s, 5m, 2h, 1d
```

**Sequence rules** fire when one event is followed by another for the same entity
within a window. `join` maps a field of the first event to a field of the second,
because Windows names the same thing differently in related events:

```yaml
logic:
  type: sequence
  first:
    match: {channel: Security, event_id: 4720}                 # account created
  then:
    match: {channel: Security, event_id: [4728, 4732, 4756], TargetSid: S-1-5-32-544}
  join:
    TargetSid: MemberSid                                       # the new account is the member added
  window: 24h
```

Events are sorted by time before threshold and sequence rules run, so files from
several hosts can be loaded in any order.

**Optional keys:**

- `details`: a template for the Details column. `{field}` inserts a field, `{A|B}`
  uses B when A is missing or `-`, `{A|"text"}` falls back to literal text, and
  sequence rules use `first.` and `then.` prefixes. For example
  `'{subject_user} -> network as {TargetOutboundUserName|"(not logged)"}'`.
- `suppresses: [rule-id, ...]`: rules this one makes redundant. A detection of a
  listed rule is dropped when this rule fired on every one of its events.
- `covers_tracks: true`: the rule records an attacker hiding activity, weighed by
  its position in an incident as described above.

### Writing a rule

1. Find the event that records the behaviour, and a sample `.evtx` that contains
   it. `vigil tui` search with a raw field (`GrantedAccess:0x1410`) helps to see
   which fields are filled in.
2. Copy the closest built-in rule to `my-rules/<id>.yml` and change the `match`,
   ATT&CK mapping, severity and `false_positives`.
3. Check it: `vigil rules --rules my-rules/`. Rule files are validated strictly:
   an unknown key, bad modifier or invalid regex stops with the file name and the
   problem, rather than silently disabling the rule.
4. Run it: `vigil scan path/to/logs --rules my-rules/`, and on a log set where it
   must *not* fire, to see the false positives.
5. For a built-in rule, add matching and non-matching events to
   `tests/test_builtin_rules.py`, add the expected sample hits to
   `scripts/validation_expectations.yml` and run
   `python scripts/validate_samples.py --check`.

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
| `event-log-cleared` | T1070.001 | low | Security 1102 or System 104; `covers_tracks` (low alone; context raises it) |
| `scheduled-task-created` | T1053.005 | low | 4698 |
| `service-installed` | T1543.003 | low | 7045 or 4697 |
| `service-installed-suspicious-command` | T1543.003, T1569.002 | high | New service running cmd, PowerShell, a LOLBin, a named pipe or a user-writable path |
| `suspicious-powershell-scriptblock` | T1059.001 | medium | 4104 with IEX, downloads, Base64/Gzip loaders, MiniDumpWriteDump, AMSI bypass, obfuscation |
| `lsass-memory-access` | T1003.001 | high | Sysmon 10 on lsass.exe with memory-read access rights, system processes excluded by path |
| `dcsync` | T1003.006 | critical | 4662 with directory-replication GUIDs by a non-computer account |
| `office-spawning-shell` | T1566.001, T1204.002 | high | Office app starting a shell or LOLBin (Sysmon 1 or 4688) |
| `run-key-persistence` | T1547.001 | medium | Sysmon 13 on Run / RunOnce / RunOnceEx / Policies\Explorer\Run |

"Low" rules record activity that is normal on its own but meaningful next to other
detections; incidents are where they are weighed.

## Sigma rules

[Sigma](https://sigmahq.io) is the common format for community detection rules.
`--sigma <file-or-folder>` (repeatable, on `scan`, `report`, `tui` and `rules`)
loads Sigma rules next to the built-in ones; add `--no-builtin` for Sigma only.
Vigil reads the YAML itself: there is no conversion step and no SIEM backend.

```bash
python scripts/get_samples.py --sigma      # SigmaHQ rules/windows at the commit pinned in the script
vigil rules --sigma samples/sigma/rules/windows --skipped
vigil report samples/EVTX-ATTACK-SAMPLES --sigma samples/sigma/rules/windows --html -o report.html
```

**Telling them apart.** Every detection from a Sigma rule is shown as
`sigma: <rule title>` in the tables, incident stories, the UI and both reports.
In `--json` each detection has `"source": "builtin"` or `"sigma"`, and for Sigma
`rule_id` is the Sigma rule's UUID. The detail view shows the Sigma ID, author,
status, level, logsource, condition, file, false positives and references, and
the detections filter takes `source:sigma` or `source:builtin`.

**What is mapped:**

| Sigma | Vigil |
|---|---|
| `level` | informational and low → low; medium, high, critical as they are |
| `tags` | `attack.tNNNN[.NNN]` → ATT&CK techniques; tactic tags (`attack.credential-access`, `attack.stealth`, ...) → their tactics, for every technique of the rule |
| `falsepositives`, `references`, `description`, `author`, `status` | the detail view and reports |
| Log-clearing rules (T1070.001 / T1685.005) | treated like the built-in `event-log-cleared`: [preceding activity or covering tracks](#incidents) depending on order |
| `status` | only `stable` and `test` load by default; `--sigma-status` chooses (below) |

**Logsources** (`product: windows`):

| Logsource | Events |
|---|---|
| `process_creation` | Sysmon 1 **and** Security 4688, with Sysmon names mapped to 4688 ones: `Image`→`NewProcessName`, `ParentImage`→`ParentProcessName`, `ProcessId`→`NewProcessId`, `ParentProcessId`→`ProcessId`, `User`→`SubjectUserName`, `LogonId`→`SubjectLogonId` |
| `process_access`, `image_load`, `driver_load`, `network_connection`, `dns_query`, `file_event`, `file_change`, `file_delete`, `create_remote_thread`, `raw_access_thread`, `pipe_created`, `wmi_event`, `create_stream_hash`, `process_tampering`, ... | the matching Sysmon event (10, 7, 6, 3, 22, 11, 2, 23/26, 8, 9, 17/18, 19-21, 15, 25) |
| `registry_event`, `registry_add`, `registry_delete`, `registry_set`, `registry_rename` | Sysmon 12/13/14, `registry_add` and `registry_delete` narrowed by `EventType` |
| `ps_script`, `ps_module`, `ps_classic_start`, `ps_classic_provider_start`, `ps_classic_script` | PowerShell 4104, 4103; Windows PowerShell 400, 600, 800 |
| `service: security`, `system`, `application`, `sysmon`, `powershell`, `windefend`, `taskscheduler`, `wmi`, `bits-client`, `codeintegrity-operational`, `firewall-as`, ... (35 services) | that event log channel |

**Detection logic:** selections as a map (AND), a list of maps (OR) or a list of
keywords (searched in every field); values single or as a list, `null`, numbers
and booleans; wildcards `*` and `?` with Sigma's backslash escaping; the modifiers
`contains`, `startswith`, `endswith`, `all`, `windash`, `cased`, `exists`, `re`
(with `i`, `m`, `s`) and `cidr`; conditions with `and`, `or`, `not`, parentheses,
`1 of selection_*`, `all of selection_*`, `1 of them` and `all of them`. Matching
is case-insensitive except for `re` and `cased`, as in Sigma.

**Skipped, never half-run.** A rule using anything else is skipped and counted by
reason, and a broken file never stops a scan. `vigil rules --sigma PATH` prints how
many loaded, how many were skipped, and the reasons by count (`--skipped` lists
every file). For the pinned SigmaHQ commit:

| Skipped | Reason |
|---:|---|
| 181 | `status: experimental` (not loaded by default, see below) |
| 7 | `base64offset` modifier |
| 6 | `file_access` logsource (no Windows log Vigil reads records it) |
| 1 each | `fieldref`, a keyword with `re`, the `ldap` service, `file_rename`, a rule with no category or service |

**Noise controls.** Two options keep a large community rule set from flooding
the incidents:

- `--sigma-status` (default `stable,test`) chooses which Sigma statuses load.
  Experimental rules are new and often noisy; `--sigma-status
  stable,test,experimental` adds them. Deprecated and unsupported rules can be
  loaded the same way. Rules with no status (usually your own) always load.
  Rules left out are counted by status like the other skip reasons.
- `--sigma-incident-level` (default `medium`): Sigma detections below this level
  are still listed in the detections table, the reports, the UI and `--json`, but
  do not create or join incidents. The built-in and your own Vigil rules are never
  affected, so a low built-in log clear still links into incidents.

On the samples, built-in plus Sigma rules give **108 incidents with the defaults**,
down from 119 with every status and level; `--sigma-incident-level high` gives 73,
the built-in rules alone 8. The number stays high because the samples are separate
attack recordings: 82 of the 108 incidents have all their events in one sample
file, so each is one recorded attack, not unrelated alerts chained together
([details](docs/SIGMA_VALIDATION.md#incidents)).

**Speed.** Thousands of rules cannot each look at every event. Rules are indexed
by the channel and event ID their logsource reads, and a rule whose condition
requires a file name (`Image|endswith: '\rundll32.exe'` or `OriginalFileName:
'RUNDLL32.EXE'`) is only offered events with that name; lists of values are
checked in one step (a set lookup, `str.endswith` with a tuple, one regex). On
the samples, the Windows set loads in about 1.2 s and scans 37,364 events in about
2.7 s (the built-in rules alone: under a second).

**Validation.** [docs/SIGMA_VALIDATION.md](docs/SIGMA_VALIDATION.md), generated by
`scripts/validate_sigma.py`, runs the pinned SigmaHQ Windows rules over the samples:
331 rules fire, on 201 of the 278 files. Sigma catches **12 of the 27 known misses**
of the built-in rules with a rule for the same technique, for example the
rdrleakdiag LSASS dump (a command-line rule), Startup-folder persistence, the
User Shell Folders change, `schtasks /create` without a 4698, a modified
scheduled task, and the MSSQL login failures. The report also lists the noisiest
rules. Unlike the built-in rules, the Sigma hits are not reviewed one by one.

**Overlap.** When a built-in and a Sigma rule cover the same thing, both fire and
both are shown (a cleared Security log appears as `event-log-cleared` and
`sigma: Security Eventlog Cleared`). Sigma rates that log clear high, the built-in
rule low: levels are the rule author's, Vigil does not change them.

## Validation

Every rule has unit tests with events that must and must not match. The rules are
also run against EVTX-ATTACK-SAMPLES and compared with a hand-reviewed list of what
each rule should and should not fire on. [docs/VALIDATION.md](docs/VALIDATION.md)
has the full per-file results; `python scripts/validate_samples.py --check` fails
on a regression or on a hit nobody has reviewed.

**What fires.** 12 of the 16 rules fire on the samples, on every file that records
their technique in a form they read: DCSync, the log clears, 10 LSASS dumping tools
(Mimikatz, procdump, Dumpert, Meterpreter hashdump, MalSeclogon, ...), Mimikatz
pass-the-hash, a Kerberos password spray, Run key persistence, scheduled tasks,
services with suspicious commands, malicious PowerShell and a Word macro starting
a shell. The other four (Kerberoasting, AS-REP roasting, single-account brute
force, new account added to an admin group) have no matching events in the dataset
and are tested with synthetic events only.

**Known false positives** (reviewed hits that are not the rule's technique):

- `lsass-memory-access`, 2 files: Meterpreter's `ps` and a Python process list
  every process, LSASS included, with the same read access a dump uses.
- `pass-the-hash-seclogo`, 3 files: a UAC bypass by token duplication, token
  manipulation and MalSeclogon all use the network-only logon API that pass-the-hash
  uses. Malicious, but a different technique.
- `event-log-cleared`, 24 files: real clears, made by the researchers before each
  recording. This is why the rule is low on its own, and why a clear before the
  rest of an incident is marked preceding activity.

**Known misses** (27 sample files that record a technique without the rule firing),
mostly because the evidence is in a log the rule does not read:

- LSASS dumped through Security object auditing, WerFault/SilentProcessExit or
  rdrleakdiag, with no Sysmon 10 event; and PPLdump, whose access mask is too common
  to alert on.
- PsExec-style remote services seen only as share access (5145), with no 7045.
- PowerShell recorded only in the classic log (event 800), not as 4104 script blocks.
- Startup folder persistence, where the rule only covers Run keys.
- Pass-the-hash seen from the target side (an NTLM type 3 logon), which is not
  distinguishable without a baseline of normal logons.
- A Word macro that starts mshta through a COM object, so its parent is
  explorer.exe, not Word.
- SQL Server login failures, which are in the Application log, not Security.

## Architecture

```mermaid
flowchart LR
    files[".evtx files"] --> reader["parsing.reader<br/>stream records"]
    reader --> normalise["parsing.normalise<br/>Event model"]
    yaml["rule YAML<br/>built-in + --rules"] --> loader["rules.loader<br/>strict validation"]
    sigmayaml["Sigma YAML<br/>--sigma"] --> sigma["rules.sigma<br/>logsources · modifiers · conditions<br/>skip + report the rest"]
    normalise --> engine["engine<br/>single · threshold · sequence<br/>+ Sigma index"]
    loader --> engine
    sigma --> engine
    engine --> post["engine.postprocess<br/>suppress · merge · group repeats · details"]
    allowyaml["allowlist YAML<br/>--allowlist"] --> allow["allowlist<br/>suppressed, still listed"]
    post --> allow
    allow --> incidents["incidents.grouping<br/>link entities · order · severity · IDs<br/>Sigma from --sigma-incident-level"]
    allow --> result
    normalise --> summary["parsing.summary<br/>hosts · channels · notable events"]
    incidents --> result[("ScanResult")]
    summary --> result
    result --> cli["vigil scan<br/>tables · JSON"]
    result --> report["vigil report<br/>Markdown · HTML"]
    result --> tui["vigil tui<br/>Textual UI"]
    coverage["coverage<br/>ATT&CK matrix"] --> report
    coverage --> tui
    search["search<br/>query language"] --> tui
```

`vigil/scan.py` runs the pipeline once and returns a `ScanResult`; the CLI, the
reports and the UI only present it. The UI runs the same scan in a worker thread
and also keeps every event so search can cover all of them.

## Development

```bash
pytest                                       # all tests; sample tests skip without samples/
pytest -m "not samples"                      # what CI runs
ruff check . && ruff format --check .
python scripts/validate_samples.py --check   # rebuild docs/VALIDATION.md, fail on regressions
python scripts/validate_sigma.py             # rebuild docs/SIGMA_VALIDATION.md (needs get_samples.py --sigma)
python scripts/make_demo_tape.py && vhs docs/demo.tape   # rebuild the GIF and screenshots
```

GitHub Actions runs ruff and the tests (Python 3.11 and 3.13) on every push.
The demo is recorded with [vhs](https://github.com/charmbracelet/vhs) from
[`docs/demo.tape`](docs/demo.tape), which the script regenerates so it opens the
right incident even if rule changes move it in the list.

## Limitations

- **Offline only.** Vigil reads exported `.evtx` files. It is not a SIEM and does
  not replace one: no live collection, alerting, log forwarding or long-term storage.
- **Small rule coverage.** 16 rules for well-known techniques. Anything without a
  rule is not detected, and the absence of a detection is not evidence that nothing
  happened. Four rules have no matching events in the public samples.
- **Detections need the right logging.** The Sysmon rules need Sysmon, and most
  Security log rules need the matching audit policy. Several known misses above are
  logging gaps, not rule bugs.
- **Incidents can over-group on busy servers.** Two detections on the same host
  within the window are linked even when nothing else ties them together. On a
  domain controller or file server that can merge separate activity; on the samples
  it joins separate recordings made on the same lab machine. Shorten
  `--incident-window` there, and check each incident's "linked by" list: a link
  through a logon session, account or IP is stronger evidence than the host alone.
- **Log-clear order is a heuristic.** A clear before the rest of an incident is
  treated as preceding activity, which suits lab recordings. A real attacker who
  clears logs, then acts, then is caught, would have that first clear understated.
- **Time is taken from the events.** Hosts with skewed clocks can order an
  incident's timeline wrongly or fall outside the window.
- **The UI holds every event in memory** so search can cover all of them. A few
  hundred MB of logs is fine; for much more, use `vigil scan` or `vigil report`,
  which stream.
- **Sigma support is a subset.** Not supported, so those rules are skipped and
  listed: correlation rules and aggregations (`| count()`, `timeframe`, `near`);
  the modifiers `base64`, `base64offset`, `utf16le`/`utf16be`/`wide`, `fieldref`,
  `expand` and the numeric and time comparisons (`lt`, `gt`, ...); non-Windows
  products; and Windows logsources without a log Vigil reads (`file_access`,
  `file_rename`, `ldap`, ...). Field mapping exists only for process creation in
  Security 4688; every other category needs Sysmon. Even there, 4688 lacks
  `OriginalFileName`, hashes and `IntegrityLevel` in Sysmon's form, and logs
  `SubjectUserName` without the domain, so some rules match only Sysmon.
- **Sigma rules are unreviewed and noisier.** The community rules were not
  reviewed against these samples the way the built-in rules were, and with them
  loaded there are many more incidents (108 on the samples with the default noise
  controls, instead of 8). Sigma tags
  carry no technique names, so techniques Vigil does not know show as IDs only.
- **Only `.evtx`.** JSON exports such as OTRF Security-Datasets need their own
  reader into the same event model.
- **The allowlist is only as good as its entries.** An entry that names a rule but
  no host or account suppresses that rule everywhere, including the attack that
  looks like the routine job. Keep entries narrow and review the suppressed list.
- **Validated on public lab datasets**, not on production logs, which are larger
  and noisier.

## License

MIT, see [LICENSE](LICENSE).
