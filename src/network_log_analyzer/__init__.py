"""Network Log Analyzer — syslog/auth-log analysis for brute-force and scan patterns.

Standard library only. Rule/threshold-based detection (no ML model).
Only analyse logs you own or are authorised to analyse.
"""

from .analysis import AnalysisResult, analyse_auth_events, analyse_firewall_events
from .models import AuthEvent, FirewallEvent
from .parser import parse_auth_log, parse_firewall_log

__all__ = [
    "AnalysisResult",
    "AuthEvent",
    "FirewallEvent",
    "analyse_auth_events",
    "analyse_firewall_events",
    "parse_auth_log",
    "parse_firewall_log",
]

__version__ = "0.1.0"
