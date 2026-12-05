"""Run the SigmaHQ Windows rules over EVTX-ATTACK-SAMPLES and write docs/SIGMA_VALIDATION.md.

Usage:
    python scripts/get_samples.py --sigma     # samples plus SigmaHQ at the pinned commit
    python scripts/validate_sigma.py          # writes docs/SIGMA_VALIDATION.md

The report says which Sigma rules load and which are skipped (and why), which
fire and on which sample files, which of the built-in rules' known misses
(scripts/validation_expectations.yml) a Sigma rule now catches, and which rules
are the noisiest. Unlike the built-in rules, the community rules are not
hand-reviewed here: a hit is not a confirmed true positive.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from get_samples import SIGMA_COMMIT  # noqa: E402

from vigil.models import Detection  # noqa: E402
from vigil.rules import Rule  # noqa: E402
from vigil.rules.sigma import SigmaLoad, load_sigma  # noqa: E402
from vigil.scan import ScanResult, run_scan  # noqa: E402

DEFAULT_SAMPLES = ROOT / "samples" / "EVTX-ATTACK-SAMPLES"
DEFAULT_SIGMA = ROOT / "samples" / "sigma"
EXPECTATIONS = ROOT / "scripts" / "validation_expectations.yml"
DEFAULT_OUT = ROOT / "docs" / "SIGMA_VALIDATION.md"
NOISY = 15


@dataclass
class Miss:
    builtin_rule: str
    file: str
    why: str
    same_technique: list[Rule]  # Sigma rules that fired on the file, same ATT&CK technique
    other: list[Rule]  # Sigma rules that fired on the file for something else


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--samples", type=Path, default=DEFAULT_SAMPLES)
    parser.add_argument("--sigma", type=Path, default=DEFAULT_SIGMA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    rules_dir = args.sigma / "rules" / "windows"
    if not args.samples.is_dir() or not rules_dir.is_dir():
        print(
            "samples or SigmaHQ rules missing: run scripts/get_samples.py --sigma", file=sys.stderr
        )
        return 1
    commit = (args.sigma / "COMMIT").read_text().strip() if (args.sigma / "COMMIT").exists() else ""
    if commit != SIGMA_COMMIT:
        print(
            f"samples/sigma is at {commit or 'an unknown commit'}, the pinned commit is "
            f"{SIGMA_COMMIT}: run scripts/get_samples.py --sigma --force",
            file=sys.stderr,
        )
        return 1

    start = time.perf_counter()
    loaded = load_sigma([rules_dir])
    load_time = time.perf_counter() - start
    start = time.perf_counter()
    scan = run_scan(args.samples, loaded.rules)
    scan_time = time.perf_counter() - start

    expectations = yaml.safe_load(EXPECTATIONS.read_text(encoding="utf-8"))
    text = render(loaded, scan, expectations, args.samples, rules_dir, load_time, scan_time)
    args.out.write_text(text, encoding="utf-8")
    fired = len({d.rule.id for d in scan.detections})
    print(
        f"wrote {args.out.relative_to(ROOT)}: {len(loaded.rules)} loaded, "
        f"{len(loaded.skipped)} skipped, {fired} fired; load {load_time:.2f}s, "
        f"scan {scan_time:.2f}s"
    )
    return 0


# --------------------------------------------------------------------------- analysis


def files_of(detection: Detection) -> set[str]:
    return {Path(e.source_file).name for e in detection.events}


def by_rule(scan: ScanResult) -> dict[str, list[Detection]]:
    grouped: dict[str, list[Detection]] = defaultdict(list)
    for detection in scan.detections:
        grouped[detection.rule.id].append(detection)
    return grouped


def known_misses(
    scan: ScanResult, expectations: dict[str, Any], builtin: dict[str, set[str]]
) -> list[Miss]:
    on_file: dict[str, dict[str, Rule]] = defaultdict(dict)
    for detection in scan.detections:
        for name in files_of(detection):
            on_file[name][detection.rule.id] = detection.rule
    misses = []
    for rule_id, spec in expectations.items():
        for name, why in (spec.get("known_misses") or {}).items():
            techniques = builtin.get(rule_id, set())
            same, other = [], []
            for rule in sorted(on_file.get(name, {}).values(), key=lambda r: r.title):
                if any(_related(t.id, techniques) for t in rule.techniques):
                    same.append(rule)
                else:
                    other.append(rule)
            misses.append(Miss(rule_id, name, " ".join(str(why).split()), same, other))
    return misses


def _related(technique: str, wanted: set[str]) -> bool:
    """Same technique, or a parent/sub-technique of it (T1003 and T1003.001)."""
    return any(technique.split(".")[0] == w.split(".")[0] for w in wanted)


def builtin_techniques() -> dict[str, set[str]]:
    from vigil.rules import BUILTIN_DIR, load_rules

    rules, _errors = load_rules([BUILTIN_DIR])
    return {r.id: {t.id for t in r.techniques} for r in rules}


# --------------------------------------------------------------------------- rendering


def render(
    loaded: SigmaLoad,
    scan: ScanResult,
    expectations: dict[str, Any],
    samples: Path,
    rules_dir: Path,
    load_time: float,
    scan_time: float,
) -> str:
    grouped = by_rule(scan)
    fired_rules = sorted(
        (detections[0].rule for detections in grouped.values()),
        key=lambda r: (-r.severity, r.title.lower()),
    )
    fired_files = {name for d in scan.detections for name in files_of(d)}
    sample_files = sorted(p.name for p in samples.rglob("*.evtx"))
    misses = known_misses(scan, expectations, builtin_techniques())
    caught = [m for m in misses if m.same_technique]
    by_level = Counter(dict(r.meta)["Level"] for r in loaded.rules)
    fired_levels = Counter(dict(r.meta)["Level"] for r in fired_rules)

    lines = [
        "# SigmaHQ rules against EVTX-ATTACK-SAMPLES",
        "",
        "Generated by `scripts/validate_sigma.py`. The community rules are run as Vigil "
        "loads them (`--sigma`), without the built-in rules, over the same samples as "
        "[VALIDATION.md](VALIDATION.md). Unlike the built-in rules, the Sigma hits have "
        "**not** been reviewed one by one: a hit means the rule matched, not that the "
        "match is a true positive.",
        "",
        f"- SigmaHQ: [`{SIGMA_COMMIT[:12]}`](https://github.com/SigmaHQ/sigma/tree/{SIGMA_COMMIT}) "
        f"(pinned in `scripts/get_samples.py`), `rules/windows`, {loaded.files:,} files",
        f"- Dataset: EVTX-ATTACK-SAMPLES, {len(sample_files)} files, {scan.stats.events:,} events",
        f"- Timing: {len(loaded.rules):,} rules loaded in {load_time:.1f} s, samples "
        f"scanned in {scan_time:.1f} s (one run, on the machine that generated this "
        "report; the built-in rules alone take under a second)",
        f"- Generated: {datetime.now(UTC):%Y-%m-%d}",
        "",
        "## Summary",
        "",
        "| | |",
        "|---|---|",
        f"| Rules loaded | {len(loaded.rules):,} ({_levels(by_level)}) |",
        f"| Rules skipped | {len(loaded.skipped)} (reasons below) |",
        f"| Rules that fired | {len(fired_rules)} ({_levels(fired_levels)}) |",
        f"| Detections | {len(scan.detections):,}, on {len(fired_files)} of "
        f"{len(sample_files)} sample files |",
        f"| Built-in known misses caught | {len(caught)} of {len(misses)} "
        "(same ATT&CK technique) |",
        "",
    ]
    lines += _skipped(loaded)
    lines += _caught(misses)
    lines += _noisy(grouped)
    lines += _fired(grouped, fired_rules)
    return "\n".join(lines) + "\n"


def _levels(counts: Counter[str]) -> str:
    order = ("critical", "high", "medium", "low", "informational")
    return ", ".join(f"{counts[level]:,} {level}" for level in order if counts[level])


def _skipped(loaded: SigmaLoad) -> list[str]:
    lines = [
        "## Skipped rules",
        "",
        "Rules using a feature Vigil does not run are skipped, never run half-understood. "
        "`vigil rules --sigma PATH --skipped` gives the same list for any rule set.",
        "",
        "| Rules | Reason | Files |",
        "|---:|---|---|",
    ]
    for reason, count in loaded.reasons():
        names = sorted(s.path.name for s in loaded.skipped if s.reason == reason)
        lines.append(f"| {count} | {_cell(reason)} | {', '.join(f'`{n}`' for n in names)} |")
    return [*lines, ""]


def _caught(misses: list[Miss]) -> list[str]:
    lines = [
        "## Built-in known misses",
        "",
        "Every file [VALIDATION.md](VALIDATION.md) lists as a known miss of a built-in "
        "rule, and the Sigma rules that fire on it. *Same technique* means a Sigma rule "
        "tagged with the built-in rule's ATT&CK technique (or a parent or sub-technique "
        "of it) fired on the file; other hits on the file are listed separately and may "
        "be about something else in the recording.",
        "",
        "| Built-in rule | Sample file | Why the built-in rule misses it | Caught by Sigma "
        "(same technique) | Other Sigma hits |",
        "|---|---|---|---|---|",
    ]
    for miss in sorted(misses, key=lambda m: (not m.same_technique, m.builtin_rule, m.file)):
        same = "<br>".join(_rule_ref(r) for r in miss.same_technique) or "no"
        other = ", ".join(_rule_ref(r) for r in miss.other[:4])
        if len(miss.other) > 4:
            other += f" (+{len(miss.other) - 4} more)"
        lines.append(
            f"| `{miss.builtin_rule}` | `{miss.file}` | {_cell(_clip(miss.why, 220))} "
            f"| {same} | {other or '-'} |"
        )
    return [*lines, ""]


def _noisy(grouped: dict[str, list[Detection]]) -> list[str]:
    ranked = sorted(
        grouped.values(),
        key=lambda ds: (-sum(len(d.events) for d in ds), -len(ds), ds[0].rule.title),
    )[:NOISY]
    lines = [
        "## Noisiest rules",
        "",
        f"The {NOISY} rules with the most matching events. In a lab dataset many of these "
        "are real attack activity recorded many times; on production logs they are the "
        "first candidates for tuning or `--min-severity`.",
        "",
        "| Rule | Level | Events | Detections | Files |",
        "|---|---|---:|---:|---:|",
    ]
    for detections in ranked:
        rule = detections[0].rule
        files = {n for d in detections for n in files_of(d)}
        events = sum(len(d.events) for d in detections)
        lines.append(
            f"| {_rule_ref(rule)} | {dict(rule.meta)['Level']} | {events} "
            f"| {len(detections)} | {len(files)} |"
        )
    return [*lines, ""]


def _fired(grouped: dict[str, list[Detection]], fired_rules: list[Rule]) -> list[str]:
    lines = [
        "## Rules that fired",
        "",
        "Every Sigma rule with at least one detection, highest level first, with the "
        "sample files it fired on.",
        "",
        "| Rule | Level | ATT&CK | Logsource | Detections | Sample files |",
        "|---|---|---|---|---:|---|",
    ]
    for rule in fired_rules:
        detections = grouped[rule.id]
        files = sorted({n for d in detections for n in files_of(d)}, key=str.lower)
        shown = ", ".join(f"`{n}`" for n in files[:4])
        if len(files) > 4:
            shown += f" (+{len(files) - 4} more)"
        lines.append(
            f"| {_rule_ref(rule)} | {dict(rule.meta)['Level']} "
            f"| {', '.join(t.id for t in rule.techniques) or '-'} "
            f"| {dict(rule.meta)['Logsource']} | {len(detections)} | {shown} |"
        )
    return [*lines, ""]


def _rule_ref(rule: Rule) -> str:
    name = dict(rule.meta).get("File", "")
    return f"{_cell(rule.title)} (`{name}`)" if name else _cell(rule.title)


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|").replace("<", "&lt;")


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


if __name__ == "__main__":
    raise SystemExit(main())
