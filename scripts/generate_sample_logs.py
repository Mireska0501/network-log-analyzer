#!/usr/bin/env python3
"""Regenerate the synthetic sample logs in data/ (fictional data only)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from network_log_analyzer.generator import generate_auth_log, generate_firewall_log

if __name__ == "__main__":
    outdir = Path(__file__).resolve().parent.parent / "data"
    outdir.mkdir(exist_ok=True)
    (outdir / "sample_auth.log").write_text(generate_auth_log(), encoding="utf-8")
    (outdir / "sample_firewall.log").write_text(generate_firewall_log(), encoding="utf-8")
    print(f"Wrote {outdir / 'sample_auth.log'}")
    print(f"Wrote {outdir / 'sample_firewall.log'}")
