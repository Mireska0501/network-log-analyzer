# Network Log Analyzer

Analyse SSH auth logs and firewall logs for brute-force and scan patterns —
a triage aid for a security analyst, built from a B.Sc. in Computer Networks
and hands-on network forensics / penetration-testing study.

## Read this first — what this is NOT

- **No machine-learning model.** Detection is rule/threshold based:
  brute force = N failed logins from one IP inside a time window;
  port scan = M distinct destination ports from one IP inside a window;
  repeated denials = a count threshold. Thresholds are documented
  constants in `src/network_log_analyzer/models.py` — tune them to your site.
- **Synthetic sample data only.** The logs in `data/` are generated, not
  from a real server. Bring your own logs in the documented formats.
- **No live capture, no auto-blocking.** This reads log files after the
  fact. Findings are leads for a human to investigate — never block an IP
  on the basis of this tool alone.
- **Only analyse logs you own or are explicitly authorised to analyse.**

## What it does

- **Parse** two log formats (strict — bad lines are counted and reported,
  never silently skipped):
  - SSH auth log (OpenSSH syslog style):
    `Jan 15 10:02:11 server sshd[1234]: Failed password for root from 203.0.113.45 port 51234 ssh2`
    (ISO-8601 timestamps are also accepted.)
  - Firewall/connection log:
    `2026-01-15T10:02:11Z ALLOW TCP 192.168.1.10:12345 -> 10.0.0.5:80`
- **Detect**:
  - Brute force — 5+ failed logins from one IP in 10 minutes (default).
  - Port scan — 10+ distinct destination ports from one IP in 10 minutes.
  - Repeated denials — 20+ DENY actions from one IP.
  - Top talkers and an events-per-hour histogram.
- **Report** as text, Markdown, or JSON, with findings ranked by severity
  and a recommended next step for each.

## Install

Requires Python 3.9+. No runtime dependencies (standard library only).

```
git clone https://github.com/Mireska0501/network-log-analyzer.git
cd network-log-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # pytest, for tests only
```

Or install the command: `pip install -e .` then `network-log-analyzer analyze ...`

## Usage

```
# Analyse the synthetic sample logs (auto-detects the log type)
python -m network_log_analyzer analyze data/sample_auth.log
python -m network_log_analyzer analyze data/sample_firewall.log

# Markdown or JSON report, written to a file
python -m network_log_analyzer analyze data/sample_auth.log --format markdown --output report.md
python -m network_log_analyzer analyze data/sample_firewall.log --format json --output report.json

# Tune the thresholds
python -m network_log_analyzer analyze data/sample_auth.log --window-minutes 10 --failed-threshold 5
python -m network_log_analyzer analyze data/sample_firewall.log --scan-ports 10 --denied-threshold 20

# Regenerate the synthetic sample logs
python -m network_log_analyzer generate --output-dir data
# or: python scripts/generate_sample_logs.py
```

## Example output

Real output on the included synthetic logs:

```
$ python -m network_log_analyzer analyze data/sample_auth.log
Network Log Analysis
Events: 23  Bad lines: 2
Findings: 1 (1 HIGH, 0 MEDIUM)

Findings (highest first):
[HIGH] brute_force — 203.0.113.45: 8 failed logins in 10 minutes (threshold 5)
    Window: 2026-01-15 09:30:00 to 2026-01-15 09:34:26
    -> Investigate this IP; if it is not a known host, consider blocking it
       at the firewall and check whether any account was compromised.
       Do not auto-block without review.
```

```
$ python -m network_log_analyzer analyze data/sample_firewall.log
Network Log Analysis
Events: 80  Bad lines: 1
Findings: 2 (1 HIGH, 1 MEDIUM)

Findings (highest first):
[HIGH] port_scan — 198.51.100.23: 15 distinct destination ports in 10 minutes (threshold 10)
    -> Investigate this IP for reconnaissance; check whether any scanned
       service responded and consider blocking it.
[MEDIUM] repeated_denied — 198.51.100.23: 25 denied connections (threshold 20)
    -> Check what this IP is repeatedly trying to reach; it may be a
       misconfigured client, a scanner, or a blocked service.
```

What it found, in plain terms:

- **203.0.113.45** — 8 failed SSH logins in ~5 minutes, trying
  `root` / `admin` / `test`: a brute-force attempt. Normal hosts in the
  same log have at most 3 isolated failures and are not flagged.
- **198.51.100.23** — probed 15 distinct ports in ~8 minutes, then 25
  denied connections to port 22: a scanner. Normal hosts only touch
  ports 80/443/53 and are not flagged.

## Tests

```
PYTHONPATH=src python -m pytest -q
# 18 passed
```

Tests cover both parsers (including bad-line reporting), brute-force
detection and its threshold boundaries (exactly 5 flagged, 4 not;
failures spread over hours not flagged; accepted logins not counted),
port-scan detection (distinct ports, not repeats), repeated denials,
top talkers, reporters, and CLI end-to-end on the synthetic logs.

## Project layout

```
src/network_log_analyzer/
  models.py      event models, documented thresholds
  parser.py      auth-log + firewall-log parsers, bad-line reporting
  analysis.py    brute-force / port-scan / denied detectors
  reporters.py   text / Markdown / JSON reports
  generator.py   synthetic log generator (fictional data)
  cli.py         analyze / generate subcommands
scripts/
  generate_sample_logs.py   regenerate data/sample_*.log
data/
  sample_auth.log       synthetic SSH auth log (labelled synthetic)
  sample_firewall.log   synthetic firewall log (labelled synthetic)
tests/
  test_network_log_analyzer.py   18 tests
```

## Limitations

- Only the two documented log formats are supported; other formats
  (e.g. Windows Event Log, Suricata JSON) need a new parser.
- Sliding-window thresholds are heuristics: a slow, distributed attack
  (many IPs, few attempts each) will not cross a per-IP threshold.
- Timestamps in syslog-format auth lines carry no year (assumed 2026);
  use ISO timestamps for multi-year logs.
- No correlation across log sources — auth and firewall logs are
  analysed separately.

## Tech stack

Python 3.9+ standard library only (`re`, `collections`, `ipaddress`-free
validation, `datetime`, `argparse`). `pytest` for tests.

## License

MIT — see `LICENSE`.
