"""Tests for the network log analyzer."""

from datetime import datetime, timedelta

import pytest

from network_log_analyzer.analysis import (
    analyse_auth_events,
    analyse_firewall_events,
)
from network_log_analyzer.generator import (
    BRUTE_FORCE_IP,
    SCANNER_IP,
    generate_auth_log,
    generate_firewall_log,
)
from network_log_analyzer.models import AuthEvent, FirewallEvent
from network_log_analyzer.parser import (
    detect_log_type,
    parse_auth_log,
    parse_firewall_log,
)
from network_log_analyzer.reporters import to_json, to_markdown, to_text


def _auth(ts, result, ip, user="root"):
    return AuthEvent(timestamp=ts, result=result, user=user, src_ip=ip, port=50000)


def _fw(ts, action, ip, dport, proto="TCP"):
    return FirewallEvent(timestamp=ts, action=action, protocol=proto,
                         src_ip=ip, src_port=40000, dst_ip="10.0.0.5",
                         dst_port=dport)


BASE = datetime(2026, 1, 15, 9, 0, 0)


# --- Parsers ---

def test_parse_auth_log_accepted_and_failed():
    text = (
        "Jan 15 10:02:11 server sshd[1234]: Failed password for root from 203.0.113.45 port 51234 ssh2\n"
        "Jan 15 10:03:40 server sshd[1234]: Accepted password for alice from 192.168.1.10 port 51235 ssh2\n"
    )
    parsed = parse_auth_log(text)
    assert len(parsed.events) == 2
    assert parsed.events[0].result == "failed"
    assert parsed.events[0].src_ip == "203.0.113.45"
    assert parsed.events[0].timestamp == datetime(2026, 1, 15, 10, 2, 11)
    assert parsed.events[1].result == "accepted"
    assert parsed.events[1].user == "alice"
    assert parsed.bad_lines == []


def test_parse_auth_log_iso_timestamp():
    parsed = parse_auth_log(
        "2026-01-15T10:02:11 Failed password for root from 203.0.113.45 port 51234 ssh2\n"
    )
    assert len(parsed.events) == 1
    assert parsed.events[0].timestamp == datetime(2026, 1, 15, 10, 2, 11)


def test_parse_auth_log_bad_lines_reported_not_skipped():
    text = (
        "Jan 15 10:02:11 server sshd[1234]: Failed password for root from 203.0.113.45 port 51234 ssh2\n"
        "this line is garbage\n"
        "Jan 15 10:02:12 server sshd[1234]: Failed password for root from 999.999.999.999 port 1 ssh2\n"
    )
    parsed = parse_auth_log(text)
    assert len(parsed.events) == 1
    assert len(parsed.bad_lines) == 2
    assert parsed.bad_lines[0][0] == 2  # line number
    assert parsed.bad_lines[1][0] == 3


def test_parse_firewall_log():
    text = (
        "2026-01-15T10:02:11Z ALLOW TCP 192.168.1.10:12345 -> 10.0.0.5:80\n"
        "2026-01-15T10:02:12Z DENY UDP 203.0.113.45:40001 -> 10.0.0.5:22\n"
    )
    parsed = parse_firewall_log(text)
    assert len(parsed.events) == 2
    assert parsed.events[0].action == "ALLOW"
    assert parsed.events[0].dst_port == 80
    assert parsed.events[1].action == "DENY"
    assert parsed.events[1].protocol == "UDP"
    assert parsed.bad_lines == []


def test_parse_firewall_log_bad_lines_reported():
    parsed = parse_firewall_log("2026-01-15T10:02:11Z ALLOW TCP 1.2.3.4:1 -> 5.6.7.8:80\nnot a firewall line\n")
    assert len(parsed.events) == 1
    assert len(parsed.bad_lines) == 1


def test_detect_log_type():
    assert detect_log_type("Jan 15 10:02:11 server sshd[1]: Failed password for root from 1.1.1.1 port 1 ssh2") == "auth"
    assert detect_log_type("2026-01-15T10:00:00Z ALLOW TCP 1.1.1.1:1 -> 2.2.2.2:80") == "firewall"
    assert detect_log_type("hello world") == "unknown"


# --- Detectors ---

def test_brute_force_detected():
    events = [_auth(BASE + timedelta(seconds=30 * i), "failed", "203.0.113.45")
              for i in range(6)]
    result = analyse_auth_events(events)
    assert len(result.findings) == 1
    assert result.findings[0].kind == "brute_force"
    assert result.findings[0].severity == "HIGH"
    assert result.findings[0].src_ip == "203.0.113.45"
    assert result.findings[0].count == 6


def test_brute_force_threshold_boundary():
    # Exactly 5 failures in the window -> flagged (threshold is >=).
    events = [_auth(BASE + timedelta(minutes=i), "failed", "203.0.113.45")
              for i in range(5)]
    assert len(analyse_auth_events(events).findings) == 1
    # 4 failures -> not flagged.
    events = [_auth(BASE + timedelta(minutes=i), "failed", "203.0.113.45")
              for i in range(4)]
    assert analyse_auth_events(events).findings == []


def test_brute_force_spread_out_failures_not_flagged():
    # 6 failures, but spread over hours — never 5 within 10 minutes.
    events = [_auth(BASE + timedelta(hours=i), "failed", "203.0.113.45")
              for i in range(6)]
    assert analyse_auth_events(events).findings == []


def test_brute_force_accepted_logins_do_not_count():
    events = [_auth(BASE + timedelta(minutes=i), "accepted", "203.0.113.45")
              for i in range(10)]
    assert analyse_auth_events(events).findings == []


def test_port_scan_detected():
    events = [_fw(BASE + timedelta(seconds=20 * i), "ALLOW", "198.51.100.23", 20 + i)
              for i in range(12)]
    result = analyse_firewall_events(events)
    assert any(f.kind == "port_scan" and f.src_ip == "198.51.100.23"
               for f in result.findings)


def test_port_scan_threshold_boundary():
    events = [_fw(BASE + timedelta(seconds=20 * i), "ALLOW", "198.51.100.23", 20 + i)
              for i in range(10)]
    assert any(f.kind == "port_scan" for f in analyse_firewall_events(events).findings)
    # Same port 9 times is not a scan — distinct ports matter.
    events = [_fw(BASE + timedelta(seconds=20 * i), "ALLOW", "198.51.100.23", 80)
              for i in range(9)]
    assert analyse_firewall_events(events).findings == []


def test_repeated_denied_detected():
    events = [_fw(BASE + timedelta(minutes=i), "DENY", "198.51.100.23", 22)
              for i in range(21)]
    result = analyse_firewall_events(events)
    assert any(f.kind == "repeated_denied" and f.severity == "MEDIUM"
               for f in result.findings)


def test_top_talkers_and_per_hour():
    events = [_fw(BASE + timedelta(minutes=i), "ALLOW", "192.168.1.10", 80)
              for i in range(12)]
    events += [_fw(BASE + timedelta(hours=1), "ALLOW", "192.168.1.11", 443)]
    result = analyse_firewall_events(events)
    assert ("192.168.1.10", 12) in result.top_talkers
    assert ("192.168.1.11", 1) not in result.top_talkers  # below min events
    assert len(result.per_hour) == 2


# --- End to end on the synthetic logs ---

def test_synthetic_auth_log_flags_brute_force_ip_only():
    parsed = parse_auth_log(generate_auth_log())
    result = analyse_auth_events(parsed.events, bad_lines=len(parsed.bad_lines))
    ips = {f.src_ip for f in result.findings}
    assert BRUTE_FORCE_IP in ips
    assert "192.168.1.10" not in ips
    assert "192.168.1.11" not in ips
    assert result.bad_lines == 2


def test_synthetic_firewall_log_flags_scanner_only():
    parsed = parse_firewall_log(generate_firewall_log())
    result = analyse_firewall_events(parsed.events, bad_lines=len(parsed.bad_lines))
    kinds = {(f.kind, f.src_ip) for f in result.findings}
    assert ("port_scan", SCANNER_IP) in kinds
    assert ("repeated_denied", SCANNER_IP) in kinds
    assert not any(ip in ("192.168.1.10", "192.168.1.11") for _, ip in kinds)
    assert result.bad_lines == 1


def test_reporters_include_flagged_ip():
    parsed = parse_auth_log(generate_auth_log())
    result = analyse_auth_events(parsed.events)
    assert BRUTE_FORCE_IP in to_text(result)
    assert BRUTE_FORCE_IP in to_markdown(result)
    assert BRUTE_FORCE_IP in to_json(result)
    assert "brute_force" in to_json(result)


def test_cli_analyze_end_to_end(tmp_path, capsys):
    from network_log_analyzer.cli import main

    auth_path = tmp_path / "auth.log"
    auth_path.write_text(generate_auth_log(), encoding="utf-8")
    assert main(["analyze", str(auth_path), "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert BRUTE_FORCE_IP in out
    assert "brute_force" in out
