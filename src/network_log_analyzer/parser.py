"""Parsers for SSH auth logs and generic firewall/connection logs.

Auth-log format (OpenSSH syslog style), one event per line::

    Jan 15 10:02:11 server sshd[1234]: Failed password for root from 203.0.113.45 port 51234 ssh2
    Jan 15 10:03:40 server sshd[1234]: Accepted password for alice from 192.168.1.10 port 51235 ssh2

An ISO-8601 timestamp is also accepted at the start of the line::

    2026-01-15T10:02:11 Failed password for root from 203.0.113.45 port 51234 ssh2

Firewall-log format, one event per line::

    2026-01-15T10:02:11Z ALLOW TCP 192.168.1.10:12345 -> 10.0.0.5:80
    2026-01-15T10:02:12Z DENY  UDP 203.0.113.45:40001 -> 10.0.0.5:22

Bad lines are never silently skipped: they are counted and reported
with a line number and a reason, so a malformed log cannot hide events.
"""

import re
from datetime import datetime

from .models import AuthEvent, FirewallEvent, ParseResult

_SYSLOG_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_DEFAULT_YEAR = 2026

_AUTH_RE = re.compile(
    r"(?:(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?)"
    r"|(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}))"
    r"(?:\s+\S+\s+sshd\[\d+\]:|\s+)"
    r"\s*(?P<result>Accepted|Failed) password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+) ssh2"
)

_FIREWALL_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?)\s+"
    r"(?P<action>ALLOW|DENY)\s+(?P<proto>TCP|UDP)\s+"
    r"(?P<src>\d{1,3}(?:\.\d{1,3}){3}):(?P<sport>\d+)\s+->\s+"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3}):(?P<dport>\d+)\s*$"
)


def _parse_syslog_timestamp(mon: str, day: str, time: str) -> datetime:
    month = _SYSLOG_MONTHS.get(mon)
    if month is None:
        raise ValueError(f"unknown month {mon!r}")
    hour, minute, second = (int(p) for p in time.split(":"))
    return datetime(_DEFAULT_YEAR, month, int(day), hour, minute, second)


def _valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def parse_auth_log(text: str) -> ParseResult:
    """Parse SSH auth-log text into AuthEvents, reporting bad lines."""
    result = ParseResult()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        match = _AUTH_RE.search(line)
        if not match:
            result.bad_lines.append((lineno, line, "does not match auth-log format"))
            continue
        if not _valid_ip(match.group("ip")):
            result.bad_lines.append((lineno, line, "invalid source IP"))
            continue
        try:
            if match.group("iso"):
                ts = datetime.fromisoformat(match.group("iso").rstrip("Z"))
            else:
                ts = _parse_syslog_timestamp(
                    match.group("mon"), match.group("day"), match.group("time")
                )
        except ValueError as exc:
            result.bad_lines.append((lineno, line, f"bad timestamp: {exc}"))
            continue
        result.events.append(
            AuthEvent(
                timestamp=ts,
                result="accepted" if match.group("result") == "Accepted" else "failed",
                user=match.group("user"),
                src_ip=match.group("ip"),
                port=int(match.group("port")),
            )
        )
    return result


def parse_firewall_log(text: str) -> ParseResult:
    """Parse firewall-log text into FirewallEvents, reporting bad lines."""
    result = ParseResult()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        match = _FIREWALL_RE.match(line)
        if not match:
            result.bad_lines.append((lineno, line, "does not match firewall-log format"))
            continue
        if not _valid_ip(match.group("src")) or not _valid_ip(match.group("dst")):
            result.bad_lines.append((lineno, line, "invalid IP address"))
            continue
        try:
            ts = datetime.fromisoformat(match.group("ts").rstrip("Z"))
        except ValueError as exc:
            result.bad_lines.append((lineno, line, f"bad timestamp: {exc}"))
            continue
        result.events.append(
            FirewallEvent(
                timestamp=ts,
                action=match.group("action"),
                protocol=match.group("proto"),
                src_ip=match.group("src"),
                src_port=int(match.group("sport")),
                dst_ip=match.group("dst"),
                dst_port=int(match.group("dport")),
            )
        )
    return result


def detect_log_type(text: str) -> str:
    """Guess 'auth' or 'firewall' by scanning lines for a known marker.

    Bad lines are skipped while guessing, so a malformed line at the top
    of a file cannot hide the real log type.
    """
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "sshd" in line or "Failed password" in line or "Accepted password" in line:
            return "auth"
        if "ALLOW" in line or "DENY" in line:
            return "firewall"
    return "unknown"
