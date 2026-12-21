"""Shared models and documented detection thresholds."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

# --- Detection thresholds (tunable constants, documented in README) ---
# Brute force: this many failed logins from one IP inside the window.
BRUTE_FORCE_FAILED_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MINUTES = 10
# Port scan: this many distinct destination ports from one IP inside the window.
SCAN_DISTINCT_PORTS_THRESHOLD = 10
SCAN_WINDOW_MINUTES = 10
# Repeated denials: this many DENY actions from one IP in the whole log.
DENIED_COUNT_THRESHOLD = 20
# Anomaly baseline: an IP is a "top talker" if it accounts for this share of events.
TOP_TALKER_MIN_EVENTS = 10


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    result: str  # "accepted" or "failed"
    user: str
    src_ip: str
    port: Optional[int] = None


@dataclass(frozen=True)
class FirewallEvent:
    timestamp: datetime
    action: str  # "ALLOW" or "DENY"
    protocol: str  # "TCP" or "UDP"
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: int


@dataclass
class Finding:
    severity: str  # "HIGH", "MEDIUM", "LOW", "INFO"
    kind: str  # "brute_force", "port_scan", "repeated_denied", "top_talker"
    src_ip: str
    detail: str
    count: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def recommendation(self) -> str:
        if self.kind == "brute_force":
            return (
                "Investigate this IP; if it is not a known host, consider "
                "blocking it at the firewall and check whether any account "
                "was compromised. Do not auto-block without review."
            )
        if self.kind == "port_scan":
            return (
                "Investigate this IP for reconnaissance; check whether any "
                "scanned service responded and consider blocking it."
            )
        if self.kind == "repeated_denied":
            return (
                "Check what this IP is repeatedly trying to reach; it may be "
                "a misconfigured client, a scanner, or a blocked service."
            )
        return "Unusually chatty host — verify it is expected traffic."


@dataclass
class ParseResult:
    events: list = field(default_factory=list)
    bad_lines: list = field(default_factory=list)  # (line_number, line, reason)
