"""Detectors: brute force, port scans, repeated denials, top talkers.

All detectors are rule/threshold based. Thresholds live in models.py
and are tunable constants — there is no ML model here.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .models import (
    BRUTE_FORCE_FAILED_THRESHOLD,
    BRUTE_FORCE_WINDOW_MINUTES,
    DENIED_COUNT_THRESHOLD,
    SCAN_DISTINCT_PORTS_THRESHOLD,
    SCAN_WINDOW_MINUTES,
    TOP_TALKER_MIN_EVENTS,
    AuthEvent,
    Finding,
    FirewallEvent,
)


@dataclass
class AnalysisResult:
    total_events: int = 0
    findings: list = field(default_factory=list)
    top_talkers: list = field(default_factory=list)  # (ip, count)
    denied_by_ip: list = field(default_factory=list)  # (ip, count)
    per_hour: list = field(default_factory=list)  # (hour label, count)
    bad_lines: int = 0

    @property
    def high(self) -> list:
        return [f for f in self.findings if f.severity == "HIGH"]

    @property
    def medium(self) -> list:
        return [f for f in self.findings if f.severity == "MEDIUM"]


def _max_in_window(timestamps, window: timedelta) -> tuple:
    """Largest count of timestamps inside any sliding window.

    Returns (count, first, last) of the densest window.
    """
    ordered = sorted(timestamps)
    best, best_first, best_last = 0, None, None
    start = 0
    for end, ts in enumerate(ordered):
        while ordered[start] < ts - window:
            start += 1
        count = end - start + 1
        if count > best:
            best = count
            best_first, best_last = ordered[start], ts
    return best, best_first, best_last


def _max_distinct_ports_in_window(events, window: timedelta) -> tuple:
    """Largest number of distinct dst ports from one IP inside any window.

    Returns (count, first, last). Events are (timestamp, dst_port) pairs.
    """
    ordered = sorted(events)
    best, best_first, best_last = 0, None, None
    for i, (ts, _) in enumerate(ordered):
        ports = set()
        last = ts
        for ts2, port in ordered[i:]:
            if ts2 - ts > window:
                break
            ports.add(port)
            last = ts2
        if len(ports) > best:
            best = len(ports)
            best_first, best_last = ts, last
    return best, best_first, best_last


def analyse_auth_events(
    events: list,
    failed_threshold: int = BRUTE_FORCE_FAILED_THRESHOLD,
    window_minutes: int = BRUTE_FORCE_WINDOW_MINUTES,
    bad_lines: int = 0,
) -> AnalysisResult:
    """Detect brute-force login attempts in SSH auth events."""
    result = AnalysisResult(total_events=len(events), bad_lines=bad_lines)
    window = timedelta(minutes=window_minutes)
    failed_by_ip: dict = defaultdict(list)
    for event in events:
        if event.result == "failed":
            failed_by_ip[event.src_ip].append(event.timestamp)

    for ip, timestamps in sorted(failed_by_ip.items()):
        count, first, last = _max_in_window(timestamps, window)
        if count >= failed_threshold:
            result.findings.append(
                Finding(
                    severity="HIGH",
                    kind="brute_force",
                    src_ip=ip,
                    detail=(
                        f"{count} failed logins in {window_minutes} minutes "
                        f"(threshold {failed_threshold})"
                    ),
                    count=count,
                    first_seen=first,
                    last_seen=last,
                )
            )
    result.findings.sort(key=lambda f: (-f.count, f.src_ip))
    result.top_talkers = _top_talkers(events)
    result.per_hour = _per_hour(events)
    return result


def analyse_firewall_events(
    events: list,
    scan_ports_threshold: int = SCAN_DISTINCT_PORTS_THRESHOLD,
    scan_window_minutes: int = SCAN_WINDOW_MINUTES,
    denied_threshold: int = DENIED_COUNT_THRESHOLD,
    bad_lines: int = 0,
) -> AnalysisResult:
    """Detect port scans and repeated denials in firewall events."""
    result = AnalysisResult(total_events=len(events), bad_lines=bad_lines)
    window = timedelta(minutes=scan_window_minutes)
    by_ip: dict = defaultdict(list)
    denied_by_ip: Counter = Counter()
    for event in events:
        by_ip[event.src_ip].append((event.timestamp, event.dst_port))
        if event.action == "DENY":
            denied_by_ip[event.src_ip] += 1

    for ip, pairs in sorted(by_ip.items()):
        count, first, last = _max_distinct_ports_in_window(pairs, window)
        if count >= scan_ports_threshold:
            result.findings.append(
                Finding(
                    severity="HIGH",
                    kind="port_scan",
                    src_ip=ip,
                    detail=(
                        f"{count} distinct destination ports in "
                        f"{scan_window_minutes} minutes "
                        f"(threshold {scan_ports_threshold})"
                    ),
                    count=count,
                    first_seen=first,
                    last_seen=last,
                )
            )
    for ip, count in denied_by_ip.most_common():
        if count >= denied_threshold:
            result.findings.append(
                Finding(
                    severity="MEDIUM",
                    kind="repeated_denied",
                    src_ip=ip,
                    detail=f"{count} denied connections (threshold {denied_threshold})",
                    count=count,
                )
            )
    result.findings.sort(key=lambda f: (f.severity != "HIGH", -f.count, f.src_ip))
    result.denied_by_ip = denied_by_ip.most_common()
    result.top_talkers = _top_talkers(events)
    result.per_hour = _per_hour(events)
    return result


def _top_talkers(events) -> list:
    counts = Counter(e.src_ip for e in events)
    return [
        (ip, count)
        for ip, count in counts.most_common()
        if count >= TOP_TALKER_MIN_EVENTS
    ]


def _per_hour(events) -> list:
    counts = Counter(e.timestamp.strftime("%Y-%m-%d %H:00") for e in events)
    return sorted(counts.items())
