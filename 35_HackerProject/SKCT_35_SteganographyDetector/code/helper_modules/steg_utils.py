# student_name: Priyadharshan
# roll_number: 35
# project_name: Steganography Detector
# date: 2025-04-01

"""
helper_modules/steg_utils.py
Utility functions used across the steganography detector pipeline.
"""

import os
import json
from datetime import datetime

ROLL_NUMBER = "35"


def log(msg: str, level: str = "INFO"):
    """Timestamped logger."""
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}")


def load_json_report(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def summarise_reports(report_paths: list) -> list:
    """
    Given a list of report JSON paths, return a summary list
    with filename, verdict, and top entropy value.
    """
    summaries = []
    for p in report_paths:
        if not os.path.isfile(p):
            continue
        data = load_json_report(p)
        max_entropy = max(
            data["entropy"][ch]["entropy"] for ch in ["R", "G", "B"]
        )
        summaries.append({
            "file": data.get("target", "?"),
            "verdict": data.get("verdict", "?"),
            "max_entropy": max_entropy,
            "md5": data["hashes"]["md5"],
        })
    return summaries


def is_suspicious(report: dict) -> bool:
    """Quick boolean check on a loaded report dict."""
    verdict = report.get("verdict", "")
    return "HIGH" in verdict or "MEDIUM" in verdict


def print_summary_table(summaries: list):
    """Pretty-print the summary table."""
    print(f"\n{'='*80}")
    print(f"  ANALYSIS SUMMARY — Roll No. {ROLL_NUMBER}")
    print(f"{'='*80}")
    print(f"  {'File':<30} {'Verdict':<40} {'Entropy'}")
    print(f"  {'-'*30} {'-'*40} {'-'*7}")
    for s in summaries:
        fname = os.path.basename(s["file"])[:28]
        print(f"  {fname:<30} {s['verdict']:<40} {s['max_entropy']:.3f}")
    print(f"{'='*80}\n")
