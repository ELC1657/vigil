"""The report as one self-contained HTML file: inline CSS, no scripts, no external assets.

Dark on screen, matching the TUI's default theme; black on white when printed.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from vigil.models import Detection, Severity
from vigil.report.model import DETAILS_LENGTH, IncidentSection, Report
from vigil.text import channel_short, clip, event_summary, rule_count, span, stamp

CSS = """
:root {
  --bg: #0d0d0d; --panel: #161616; --line: #2a2a2a; --text: #d6d6d6; --muted: #8a8a8a;
  --primary: #00ff41; --low: #5fafff; --medium: #ffd700; --high: #ff5f5f; --critical: #af0000;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.5 ui-monospace, "JetBrains Mono", "Fira Code", Menlo, Consolas, monospace;
}
main { max-width: 1280px; margin: 0 auto; padding: 24px 28px 64px; }
h1 { color: var(--primary); font-size: 24px; margin: 0 0 4px; letter-spacing: 2px; }
h2 {
  color: var(--primary); font-size: 17px; margin: 36px 0 12px; padding: 4px 10px;
  background: var(--panel); border-left: 3px solid var(--primary);
}
h3 { font-size: 15px; margin: 28px 0 8px; color: var(--text); }
a { color: var(--primary); }
.meta, .muted { color: var(--muted); }
nav { margin: 14px 0 0; display: flex; gap: 18px; flex-wrap: wrap; }
.tiles { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin: 18px 0; }
.tile {
  background: var(--panel); border: 1px solid var(--line); padding: 10px; text-align: center;
}
.tile b { display: block; font-size: 22px; color: var(--text); }
table { border-collapse: collapse; width: 100%; margin: 8px 0 16px; }
th, td {
  text-align: left; vertical-align: top; padding: 4px 8px; border-bottom: 1px solid var(--line);
}
th { color: var(--primary); background: var(--panel); font-weight: 600; }
td.num { text-align: right; }
td.nowrap, td.time { white-space: nowrap; }
td.wrap { overflow-wrap: anywhere; }
table.detections { table-layout: fixed; }
table.detections td { overflow-wrap: anywhere; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; margin: 8px 0; }
dl.facts dt { font-weight: 700; }
dl.facts dd { margin: 0; word-break: break-word; }
.sev { padding: 0 6px; border-radius: 3px; white-space: nowrap; font-weight: 700; }
.sev.low { color: var(--low); }
.sev.medium { color: var(--medium); }
.sev.high { color: var(--high); }
.sev.critical { color: #fff; background: var(--critical); }
.incident { border: 1px solid var(--line); background: var(--panel); padding: 4px 16px 8px;
  margin: 16px 0; break-inside: avoid-page; }
.incident h3 { margin-top: 12px; }
.story { color: var(--primary); }
tr.preceding td { color: var(--muted); }
.tag { color: var(--muted); font-style: italic; }
.matrix { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px; }
.tactic { background: var(--panel); border: 1px solid var(--line); padding: 6px 8px; }
.tactic h4 { margin: 0 0 6px; color: var(--primary); font-size: 13px; text-transform: capitalize; }
.tech { margin: 0 0 6px; font-size: 12px; }
.tech.unseen { color: var(--muted); opacity: .7; }
ul.limits li { margin-bottom: 6px; }
footer { margin-top: 40px; color: var(--muted); font-size: 12px; }
@media print {
  :root { --bg: #fff; --panel: #f3f3f3; --line: #ccc; --text: #000; --muted: #555;
    --primary: #000; --low: #0050a0; --medium: #8a6d00; --high: #b00000; --critical: #8b0000; }
  body { font-size: 10.5px; }
  main { max-width: none; padding: 0; }
  nav { display: none; }
  h2 { border-left-color: #000; }
  a { color: #000; text-decoration: none; }
  .sev.critical { color: #fff; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  tr, .tile, .tactic { break-inside: avoid; }
}
@media (max-width: 800px) { .tiles { grid-template-columns: repeat(3, 1fr); } }
"""


def render_html(report: Report) -> str:
    title = f"Vigil report: {Path(report.source).name or report.source}"
    body = "\n".join(
        [
            _header(report, title),
            _summary(report),
            _incidents(report),
            _detections(report),
            _suppressed(report),
            _coverage(report),
            _skipped(report),
            _limitations(report),
            f"<footer>Vigil {escape(report.version)}. All times are UTC.</footer>",
        ]
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{escape(title)}</title>\n<style>{CSS}</style>\n</head>\n"
        f"<body>\n<main>\n{body}\n</main>\n</body>\n</html>\n"
    )


def sev(severity: Severity, raised: bool = False) -> str:
    arrow = " ↑" if raised else ""
    return f'<span class="sev {severity.label}">{severity.label}{arrow}</span>'


def _header(r: Report, title: str) -> str:
    floor = "" if r.floor is Severity.LOW else f" Showing {r.floor.label} severity and above."
    return (
        f"<header><h1>{escape(title.upper())}</h1>"
        f'<div class="meta">Source <code>{escape(r.source)}</code>. Generated '
        f"{r.generated:%Y-%m-%d %H:%M} UTC by Vigil {escape(r.version)} with "
        f"{rule_count(r.result.rules)}.{escape(floor)}</div>"
        '<nav><a href="#summary">Summary</a><a href="#incidents">Incidents</a>'
        '<a href="#detections">Detections</a>'
        + ('<a href="#suppressed">Suppressed</a>' if r.allowlist_used else "")
        + '<a href="#attack">ATT&amp;CK</a>'
        '<a href="#limitations">Limitations</a></nav></header>'
    )


def _summary(r: Report) -> str:
    stats, summary = r.result.stats, r.result.summary
    tiles = "".join(
        f'<div class="tile"><b>{r.by_severity.get(s, 0)}</b>{sev(s)}</div>'
        for s in sorted(Severity, reverse=True)
    )
    tiles += f'<div class="tile"><b>{len(r.incidents)}</b>incidents</div>'
    tiles += f'<div class="tile"><b>{summary.events:,}</b><span class="muted">events</span></div>'
    hosts = ", ".join(f"{h or '(none)'} ({n:,})" for h, n in summary.hosts.most_common(6))
    channels = ", ".join(f"{channel_short(c)} ({n:,})" for c, n in summary.channels.most_common(5))
    bad = f", {stats.bad_records:,} bad records skipped" if stats.bad_records else ""
    facts = [
        ("Files", f"{stats.files_ok} parsed, {len(stats.files_failed)} skipped"),
        ("Events", f"{summary.events:,}{bad}"),
        ("Time range", f"{stamp(summary.first)} to {stamp(summary.last)}"),
        ("Hosts", f"{len(summary.hosts)}: {hosts}"),
        ("Channels", f"{len(summary.channels)}: {channels}"),
        ("ATT&CK", f"{r.techniques_seen} of {r.techniques_covered} covered techniques seen"),
    ]
    if r.allowlist_used:
        facts.append(("Suppressed by allowlist", f"{len(r.suppressed)} (listed below)"))
    return (
        f'<section id="summary"><h2>Summary</h2><div class="tiles">{tiles}</div>'
        f"{_facts(facts)}</section>"
    )


def _incidents(r: Report) -> str:
    if not r.incidents:
        return (
            '<section id="incidents"><h2>Incidents</h2><p class="muted">No incidents: no two '
            "different rules had detections linked by host, account, source IP or logon "
            f"session within {escape(r.window)}.</p></section>"
        )
    rows = "".join(
        f'<tr><td class="nowrap"><a href="#{escape(s.incident.id)}">'
        f"{escape(s.incident.id)}</a></td>"
        f"<td>{sev(s.incident.severity, _raised(s))}</td>"
        f'<td class="num">{span(s.incident.last_seen - s.incident.first_seen)}</td>'
        f"<td>{escape(', '.join(h.split('.')[0] for h in s.incident.hosts))}</td>"
        f'<td class="story">{escape(s.story)}</td></tr>'
        for s in r.incidents
    )
    overview = (
        "<table><tr><th>Incident</th><th>Severity</th><th>Span</th><th>Hosts</th>"
        f"<th>Story</th></tr>{rows}</table>"
    )
    cards = "".join(_incident(s) for s in r.incidents)
    return f'<section id="incidents"><h2>Incidents</h2>{overview}{cards}</section>'


def _incident(section: IncidentSection) -> str:
    i = section.incident
    facts = [
        ("Severity", i.severity_reason),
        ("Story", section.story),
        (
            "When",
            f"{stamp(i.first_seen)} to {stamp(i.last_seen)} "
            f"({span(i.last_seen - i.first_seen)}), {i.event_count} events",
        ),
        ("Tactics counted", " -> ".join(i.tactics) or "-"),
        ("Hosts", ", ".join(i.hosts)),
        ("Accounts", ", ".join(i.users) or "-"),
        ("Linked by", ", ".join(i.links)),
    ]
    rows = []
    for row in section.timeline:
        tag = ' <span class="tag">(preceding activity)</span>' if row.preceding else ""
        css = ' class="preceding"' if row.preceding else ""
        if row.event is None:
            rows.append(
                f"<tr{css}><td></td><td></td><td>{escape(row.detection.rule.label)}{tag}</td>"
                f'<td></td><td></td><td class="muted">… {row.hidden} more events of this '
                "detection</td></tr>"
            )
            continue
        e = row.event
        rows.append(
            f'<tr{css}><td class="time">{stamp(row.when)}</td>'
            f"<td>{sev(row.detection.severity)}</td>"
            f"<td>{escape(row.detection.rule.label)}{tag}</td><td>{e.event_id}</td>"
            f"<td>{escape(e.computer.split('.')[0])}</td>"
            f'<td class="wrap">{escape(event_summary(e, 160))}</td></tr>'
        )
    timeline = (
        "<table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Event</th><th>Host</th>"
        f"<th>What happened</th></tr>{''.join(rows)}</table>"
    )
    return (
        f'<div class="incident" id="{escape(i.id)}"><h3>{escape(i.id)} '
        f"{sev(i.severity, _raised(section))}</h3>{_facts(facts)}{timeline}</div>"
    )


def _detections(r: Report) -> str:
    if not r.detections:
        return '<section id="detections"><h2>Detections</h2><p class="muted">None.</p></section>'
    rows = "".join(_detection_row(d) for d in r.detections)
    return (
        f'<section id="detections"><h2>Detections ({len(r.detections)})</h2>'
        f'<table class="detections">{DETECTION_COLUMNS}'
        "<tr><th>First seen</th><th>Last seen</th><th>Severity</th><th>Rule</th>"
        "<th>ATT&amp;CK</th><th>Host</th><th>Accounts</th><th>Hits</th><th>Events</th>"
        f"<th>Details</th></tr>{rows}</table>"
        f'<p class="muted">Details are cut at {DETAILS_LENGTH} characters; '
        "<code>vigil scan --json</code> has the full text.</p></section>"
    )


# Fixed widths, so long evidence wraps in its own column instead of squeezing the rest,
# on screen and on paper.
DETECTION_COLUMNS = (
    "<colgroup>"
    + "".join(f'<col style="width:{w}%">' for w in (10, 10, 7, 16, 8, 9, 9, 4, 5, 22))
    + "</colgroup>"
)


def _detection_row(d: Detection) -> str:
    last = "" if d.last_seen == d.first_seen else stamp(d.last_seen)
    return (
        f"<tr><td>{stamp(d.first_seen)}</td><td>{last}</td>"
        f"<td>{sev(d.severity)}</td><td>{escape(d.rule.label)}</td>"
        f"<td>{escape(', '.join(t.id for t in d.rule.techniques))}</td>"
        f"<td>{escape(', '.join(h.split('.')[0] for h in d.hosts))}</td>"
        f"<td>{escape(', '.join(d.users))}</td>"
        f'<td class="num">{d.occurrences}</td><td class="num">{len(d.events)}</td>'
        f'<td class="wrap">{escape(clip(d.details, DETAILS_LENGTH))}</td></tr>'
    )


def _suppressed(r: Report) -> str:
    if not r.allowlist_used:
        return ""
    if not r.suppressed:
        return (
            '<section id="suppressed"><h2>Suppressed by allowlist</h2>'
            '<p class="muted">No hits matched the allowlist.</p></section>'
        )
    rows = "".join(
        f"<tr><td>{stamp(s.detection.first_seen)}</td><td>{sev(s.detection.severity)}</td>"
        f"<td>{escape(s.detection.rule.label)}</td>"
        f"<td>{escape(', '.join(h.split('.')[0] for h in s.detection.hosts))}</td>"
        f"<td>{escape(', '.join(s.detection.users))}</td>"
        f'<td class="num">{s.detection.occurrences}</td>'
        f'<td>{escape(s.entry.name)}</td><td class="wrap">{escape(s.entry.reason)}</td></tr>'
        for s in r.suppressed
    )
    return (
        f'<section id="suppressed"><h2>Suppressed by allowlist ({len(r.suppressed)})</h2>'
        "<p>These hits matched an allowlist entry, so they are not in the detections or "
        "incidents above.</p>"
        "<table><tr><th>First seen</th><th>Severity</th><th>Rule</th><th>Host</th>"
        "<th>Accounts</th><th>Hits</th><th>Allowlist entry</th><th>Reason</th></tr>"
        f"{rows}</table></section>"
    )


def _coverage(r: Report) -> str:
    columns = []
    for tactic, cells in r.matrix.items():
        items = []
        for c in cells:
            t = c.technique
            if c.detections and c.worst is not None:
                items.append(
                    f'<div class="tech">{sev(c.worst)} <b>{escape(t.id)}</b> ({c.detections})'
                    f"<br>{escape(t.name)}</div>"
                )
            else:
                items.append(f'<div class="tech unseen">{escape(t.id)}<br>{escape(t.name)}</div>')
        columns.append(
            f'<div class="tactic"><h4>{escape(tactic.replace("-", " "))}</h4>{"".join(items)}</div>'
        )
    return (
        '<section id="attack"><h2>ATT&amp;CK techniques</h2>'
        f"<p>{r.techniques_seen} of the {r.techniques_covered} techniques the loaded rules "
        "cover were seen. Coloured: seen, in the highest severity detected (count of "
        "detections). Grey: covered by a rule, not seen. A technique serving several "
        "tactics is listed under each.</p>"
        f'<div class="matrix">{"".join(columns)}</div></section>'
    )


def _skipped(r: Report) -> str:
    failed = r.result.stats.files_failed
    if not failed:
        return ""
    rows = "".join(
        f"<tr><td><code>{escape(str(f.path))}</code></td><td>{escape(f.error or '')}</td></tr>"
        for f in failed
    )
    return (
        '<section id="skipped"><h2>Skipped files</h2><table><tr><th>File</th>'
        f"<th>Reason</th></tr>{rows}</table></section>"
    )


def _limitations(r: Report) -> str:
    items = "".join(f"<li>{escape(text)}</li>" for text in r.limitations)
    return (
        f'<section id="limitations"><h2>Limitations</h2><ul class="limits">{items}</ul></section>'
    )


def _facts(rows: list[tuple[str, str]]) -> str:
    inner = "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}</dd>" for k, v in rows)
    return f'<dl class="facts">{inner}</dl>'


def _raised(section: IncidentSection) -> bool:
    i = section.incident
    return i.severity > max(d.severity for d in i.detections)
