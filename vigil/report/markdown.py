"""The report as Markdown (GitHub-flavoured tables)."""

from __future__ import annotations

from pathlib import Path

from vigil.models import Detection, Severity
from vigil.report.model import DETAILS_LENGTH, IncidentSection, Report
from vigil.text import channel_short, clip, event_summary, rule_count, span, stamp

SEVERITY_MARK = {
    Severity.LOW: "low",
    Severity.MEDIUM: "medium",
    Severity.HIGH: "**high**",
    Severity.CRITICAL: "**CRITICAL**",
}


def render_markdown(report: Report) -> str:
    lines: list[str] = []
    lines += _header(report)
    lines += _summary(report)
    lines += _incidents(report)
    lines += _detections(report)
    lines += _suppressed(report)
    lines += _coverage(report)
    lines += _skipped(report)
    lines += ["## Limitations", ""] + [f"- {text}" for text in report.limitations] + [""]
    return "\n".join(lines)


def cell(text: object) -> str:
    """Safe inside a table cell: one line, pipes escaped, no HTML tags.

    Only '<' is escaped: that is enough to stop a tag, and leaves '->' readable.
    Backslashes are left alone, so Windows paths read as they are.
    """
    return " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")


def _header(r: Report) -> list[str]:
    floor = "" if r.floor is Severity.LOW else f" Showing {r.floor.label} severity and above."
    return [
        f"# Vigil report: {cell(Path(r.source).name or r.source)}",
        "",
        f"Source `{r.source}`. Generated {r.generated:%Y-%m-%d %H:%M} UTC by Vigil "
        f"{r.version} with {rule_count(r.result.rules)}.{floor} All times are UTC.",
        "",
    ]


def _summary(r: Report) -> list[str]:
    stats, summary = r.result.stats, r.result.summary
    counts = ", ".join(
        f"{r.by_severity.get(s, 0)} {s.label}" for s in sorted(Severity, reverse=True)
    )
    channels = ", ".join(f"{channel_short(c)} ({n:,})" for c, n in summary.channels.most_common(5))
    hosts = ", ".join(f"{h or '(none)'} ({n:,})" for h, n in summary.hosts.most_common(5))
    bad = f" ({stats.bad_records:,} bad records skipped)" if stats.bad_records else ""
    rows = [
        ("Files", f"{stats.files_ok} parsed, {len(stats.files_failed)} skipped"),
        ("Events", f"{summary.events:,}{bad}"),
        ("Time range", f"{stamp(summary.first)} to {stamp(summary.last)}"),
        ("Hosts", f"{len(summary.hosts)}: {hosts}"),
        ("Channels", f"{len(summary.channels)}: {channels}"),
        ("Detections", f"{len(r.detections)} ({counts})"),
        ("Incidents", f"{len(r.incidents)} (2+ different rules linked within {r.window})"),
        ("ATT&CK", f"{r.techniques_seen} of {r.techniques_covered} covered techniques seen"),
    ]
    if r.allowlist_used:
        rows.insert(6, ("Suppressed by allowlist", f"{len(r.suppressed)} (listed below)"))
    return (
        ["## Summary", "", "| | |", "|---|---|"]
        + [f"| **{name}** | {cell(value)} |" for name, value in rows]
        + [""]
    )


def _incidents(r: Report) -> list[str]:
    lines = ["## Incidents", ""]
    if not r.incidents:
        return [
            *lines,
            "No incidents: no two different rules had detections linked by host, account, "
            f"source IP or logon session within {r.window}.",
            "",
        ]
    lines += [
        "| Incident | Severity | Span | Hosts | Story |",
        "|---|---|---|---|---|",
    ]
    for section in r.incidents:
        i = section.incident
        lines.append(
            f"| [{i.id}](#{i.id.lower()}) | {SEVERITY_MARK[i.severity]} "
            f"| {span(i.last_seen - i.first_seen)} | {cell(', '.join(i.hosts))} "
            f"| {cell(section.story)} |"
        )
    lines.append("")
    for section in r.incidents:
        lines += _incident(section)
    return lines


def _incident(section: IncidentSection) -> list[str]:
    i = section.incident
    lines = [
        f"### {i.id}",
        "",
        f"**Severity:** {cell(i.severity_reason)}",
        "",
        f"- **Story:** {cell(section.story)}",
        f"- **When:** {stamp(i.first_seen)} to {stamp(i.last_seen)} "
        f"({span(i.last_seen - i.first_seen)}), {i.event_count} events",
        f"- **Tactics counted:** {cell(' -> '.join(i.tactics) or '-')}",
        f"- **Hosts:** {cell(', '.join(i.hosts))}",
        f"- **Accounts:** {cell(', '.join(i.users) or '-')}",
        f"- **Linked by:** {cell(', '.join(i.links))}",
        "",
        "| Time | Severity | Rule | Event | Host | What happened |",
        "|---|---|---|---|---|---|",
    ]
    for row in section.timeline:
        rule = cell(row.detection.rule.label) + (" *(preceding activity)*" if row.preceding else "")
        if row.event is None:
            lines.append(f"| | | {rule} | | | *… {row.hidden} more events of this detection* |")
            continue
        e = row.event
        lines.append(
            f"| {stamp(row.when)} | {SEVERITY_MARK[row.detection.severity]} | {rule} "
            f"| {e.event_id} | {cell(e.computer.split('.')[0])} | {cell(event_summary(e, 120))} |"
        )
    return [*lines, ""]


def _detections(r: Report) -> list[str]:
    lines = ["## Detections", ""]
    if not r.detections:
        return [*lines, "No detections.", ""]
    lines += [
        "| First seen | Last seen | Severity | Rule | ATT&CK | Host | Accounts "
        "| Hits | Events | Details |",
        "|---|---|---|---|---|---|---|---:|---:|---|",
    ]
    for d in r.detections:
        lines.append(
            f"| {stamp(d.first_seen)} | {_last(d)} | {SEVERITY_MARK[d.severity]} "
            f"| {cell(d.rule.label)} | {', '.join(t.id for t in d.rule.techniques)} "
            f"| {cell(', '.join(h.split('.')[0] for h in d.hosts))} "
            f"| {cell(', '.join(d.users))} | {d.occurrences} | {len(d.events)} "
            f"| {cell(clip(d.details, DETAILS_LENGTH))} |"
        )
    lines.append(
        f"\nDetails are cut at {DETAILS_LENGTH} characters; `vigil scan --json` has the full text."
    )
    return [*lines, ""]


def _suppressed(r: Report) -> list[str]:
    if not r.allowlist_used:
        return []
    lines = ["## Suppressed by allowlist", ""]
    if not r.suppressed:
        return [*lines, "No hits matched the allowlist.", ""]
    lines += [
        "These hits matched an allowlist entry, so they are not in the detections or "
        "incidents above.",
        "",
        "| First seen | Severity | Rule | Host | Accounts | Hits | Allowlist entry | Reason |",
        "|---|---|---|---|---|---:|---|---|",
    ]
    for item in r.suppressed:
        d = item.detection
        lines.append(
            f"| {stamp(d.first_seen)} | {d.severity.label} | {cell(d.rule.label)} "
            f"| {cell(', '.join(h.split('.')[0] for h in d.hosts))} "
            f"| {cell(', '.join(d.users))} | {d.occurrences} | {cell(item.entry.name)} "
            f"| {cell(item.entry.reason)} |"
        )
    return [*lines, ""]


def _coverage(r: Report) -> list[str]:
    lines = [
        "## ATT&CK techniques",
        "",
        f"{r.techniques_seen} of the {r.techniques_covered} techniques the loaded rules cover "
        "were seen. A technique can serve several tactics and is listed under each.",
        "",
        "| Tactic | Seen (detections) | Covered, not seen |",
        "|---|---|---|",
    ]
    for tactic, cells in r.matrix.items():
        seen = ", ".join(
            f"{c.technique.id} {cell(c.technique.name)} ({c.detections})"
            for c in cells
            if c.detections
        )
        unseen = ", ".join(f"{c.technique.id}" for c in cells if not c.detections)
        lines.append(f"| {tactic} | {seen or '-'} | {unseen or '-'} |")
    return [*lines, ""]


def _skipped(r: Report) -> list[str]:
    failed = r.result.stats.files_failed
    if not failed:
        return []
    return (
        ["## Skipped files", "", "| File | Reason |", "|---|---|"]
        + [f"| `{cell(f.path)}` | {cell(f.error or '')} |" for f in failed]
        + [""]
    )


def _last(d: Detection) -> str:
    return "" if d.last_seen == d.first_seen else stamp(d.last_seen)
