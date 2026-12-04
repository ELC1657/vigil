# Vigil

An offline Windows attack-log hunter. Load `.evtx` files, run detection rules over
them, map every hit to MITRE ATT&CK, group related hits into incidents and explore
them in a terminal UI: a small SIEM for log files on disk.

> **Status: work in progress.** EVTX parsing, the rule engine and the first
> detection rules are done. Incidents, the TUI and reports are next; the full
> README (architecture, screenshots, limitations) comes with them.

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
vigil rules                                   # list loaded rules
pytest                                        # tests (most run without the samples)
```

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
Rule files are validated strictly: an unknown key, bad modifier or invalid regex
stops the scan with the file name and the problem, rather than silently disabling
the rule. Run `vigil rules --rules my-rules/` to check your own rules.

## Built-in rules

| Rule | ATT&CK | Severity | Logic |
|---|---|---|---|
| `password-spraying` | T1110.003 | high | ≥5 distinct accounts failing from one IP in 5 min (4625, 4771, failed 4768) |
| `brute-force-single-account` | T1110.001 | medium | ≥10 failures for one account from one IP in 5 min |
| `kerberoasting-rc4` | T1558.003 | high | 4769 with RC4 (0x17), excluding krbtgt and computer accounts |
| `asrep-roasting` | T1558.004 | high | 4768 with pre-authentication type 0 |
| `pass-the-hash-seclogo` | T1550.002 | medium | 4624 logon type 9 via seclogo (also matches `runas /netonly`) |

More rules (log clearing, persistence, PowerShell, LSASS access, DCSync, ...) are in progress.

## License

MIT, see [LICENSE](LICENSE).
