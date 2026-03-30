# student_name: Priyadharshan
# roll_number: 35

"""
analyze_results.py  — Stage 3 of 3
Loads all JSON reports and prints a comparative analysis table.
"""

import os
import sys
import json
import glob
from datetime import datetime

ROLL_NUMBER = "35"

print(f"[ROLL NO: {ROLL_NUMBER}] analyze_results.py started at {datetime.now().isoformat()}")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "code"))

from helper_modules.steg_utils import load_json_report, summarise_reports, print_summary_table


def main():
    print(f"\n[*] Stage 3: Results Analysis — Roll No. {ROLL_NUMBER}")
    print(f"[*] Timestamp: {datetime.now()}\n")

    report_files = sorted(glob.glob("reports/*.json"))
    if not report_files:
        print("[!] No reports found in reports/. Run run_tool.py first.")
        sys.exit(1)

    print(f"[*] Found {len(report_files)} report(s):")
    for rf in report_files:
        print(f"    - {rf}")

    summaries = summarise_reports(report_files)
    print_summary_table(summaries)

    # Detailed per-report breakdown
    for rf in report_files:
        data = load_json_report(rf)
        print(f"\n{'─'*60}")
        print(f"  Target : {os.path.basename(data['target'])}")
        print(f"  Verdict: {data['verdict']}")
        print(f"  LSB Suspicious Channels: {sum(1 for ch in ['R','G','B'] if data['lsb_analysis'][ch]['suspicious'])}/3")
        print(f"  Chi²   Suspicious Channels: {sum(1 for ch in ['R','G','B'] if data['chi_square'][ch]['suspicious'])}/3")
        print(f"  Entropy Suspicious Channels: {sum(1 for ch in ['R','G','B'] if data['entropy'][ch]['suspicious'])}/3")
        top_strings = data.get("extracted_strings_sample", [])[:5]
        if top_strings:
            print(f"  Top strings: {', '.join(top_strings[:3])}")

    print(f"\n[+] Analysis complete at: {datetime.now().isoformat()}")
    print(f"[+] Roll No: {ROLL_NUMBER}\n")


if __name__ == "__main__":
    main()
