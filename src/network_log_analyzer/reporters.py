"""Reporters: plain text, Markdown, and JSON."""

import json

from .analysis import AnalysisResult


def to_dict(result: AnalysisResult) -> dict:
    return {
        "total_events": result.total_events,
        "bad_lines": result.bad_lines,
        "findings": [
            {
                "severity": f.severity,
                "kind": f.kind,
                "src_ip": f.src_ip,
                "detail": f.detail,
                "count": f.count,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                "recommendation": f.recommendation(),
            }
            for f in result.findings
        ],
        "top_talkers": [{"ip": ip, "events": n} for ip, n in result.top_talkers],
        "denied_by_ip": [{"ip": ip, "denied": n} for ip, n in result.denied_by_ip],
        "per_hour": [{"hour": h, "events": n} for h, n in result.per_hour],
    }


def to_json(result: AnalysisResult) -> str:
    return json.dumps(to_dict(result), indent=2)


def _finding_lines(result: AnalysisResult) -> list:
    lines = []
    if not result.findings:
        lines.append("No findings — nothing crossed a detection threshold.")
    for f in result.findings:
        lines.append(f"[{f.severity}] {f.kind} — {f.src_ip}: {f.detail}")
        if f.first_seen and f.last_seen:
            lines.append(f"    Window: {f.first_seen} to {f.last_seen}")
        lines.append(f"    -> {f.recommendation()}")
    return lines


def to_text(result: AnalysisResult) -> str:
    lines = [
        "Network Log Analysis",
        f"Events: {result.total_events}  Bad lines: {result.bad_lines}",
        f"Findings: {len(result.findings)} "
        f"({len(result.high)} HIGH, {len(result.medium)} MEDIUM)",
        "",
        "Findings (highest first):",
    ]
    lines.extend(_finding_lines(result))
    lines.append("")
    lines.append("Top talkers:")
    if result.top_talkers:
        for ip, count in result.top_talkers:
            lines.append(f"  {ip}: {count} events")
    else:
        lines.append("  (none — no IP reached 10 events)")
    if result.denied_by_ip:
        lines.append("")
        lines.append("Most denied IPs:")
        for ip, count in result.denied_by_ip[:5]:
            lines.append(f"  {ip}: {count} denied")
    if result.per_hour:
        lines.append("")
        lines.append("Events per hour:")
        for hour, count in result.per_hour:
            lines.append(f"  {hour}: {count}")
    return "\n".join(lines)


def to_markdown(result: AnalysisResult) -> str:
    lines = [
        "# Network Log Analysis",
        "",
        f"- Events: {result.total_events}",
        f"- Bad lines: {result.bad_lines}",
        f"- Findings: {len(result.findings)} "
        f"({len(result.high)} HIGH, {len(result.medium)} MEDIUM)",
        "",
        "## Findings",
        "",
    ]
    if not result.findings:
        lines.append("No findings — nothing crossed a detection threshold.")
    for f in result.findings:
        lines.append(f"### [{f.severity}] {f.kind} — `{f.src_ip}`")
        lines.append("")
        lines.append(f"- {f.detail}")
        if f.first_seen and f.last_seen:
            lines.append(f"- Window: {f.first_seen} to {f.last_seen}")
        lines.append(f"- Next step: {f.recommendation()}")
        lines.append("")
    lines.append("## Top talkers")
    lines.append("")
    if result.top_talkers:
        for ip, count in result.top_talkers:
            lines.append(f"- `{ip}`: {count} events")
    else:
        lines.append("(none — no IP reached 10 events)")
    if result.denied_by_ip:
        lines.append("")
        lines.append("## Most denied IPs")
        lines.append("")
        for ip, count in result.denied_by_ip[:5]:
            lines.append(f"- `{ip}`: {count} denied")
    if result.per_hour:
        lines.append("")
        lines.append("## Events per hour")
        lines.append("")
        for hour, count in result.per_hour:
            lines.append(f"- {hour}: {count}")
    return "\n".join(lines) + "\n"
