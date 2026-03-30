# student_name: Priyadharshan
# roll_number: 35

"""
run_tool.py  — Stage 2 of 3
Generates test images and runs the steganography detector on them.
"""

import os
import sys
import json
from datetime import datetime

ROLL_NUMBER = "35"

print(f"[ROLL NO: {ROLL_NUMBER}] run_tool.py started at {datetime.now().isoformat()}")

# Ensure project code is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "code"))

from tool_main import (
    create_clean_image,
    create_lsb_steg_image,
    create_high_entropy_image,
    generate_report,
    print_header,
)


def main():
    print_header()
    print(f"\n[*] Stage 2: Tool Execution — Roll No. {ROLL_NUMBER}")
    print(f"[*] Timestamp: {datetime.now()}\n")

    os.makedirs("demo_output", exist_ok=True)
    os.makedirs("reports", exist_ok=True)

    # ── Test Case 1: Clean image ──────────────────────────────
    print("\n[TEST CASE 1] Clean gradient image (expected: CLEAN)")
    tc1 = "demo_output/tc1_clean.png"
    create_clean_image(tc1)
    r1 = generate_report(tc1, "reports")

    # ── Test Case 2: LSB steganography image ─────────────────
    print("\n[TEST CASE 2] LSB steg image with embedded message (expected: HIGH/MEDIUM)")
    tc2 = "demo_output/tc2_steg.png"
    create_lsb_steg_image(tc2, "SKCT_35_PRIYADHARSHAN_HIDDEN_MESSAGE_2025")
    r2 = generate_report(tc2, "reports")

    # ── Test Case 3: High-entropy / random noise image ────────
    print("\n[TEST CASE 3] Random noise image (expected: HIGH entropy)")
    tc3 = "demo_output/tc3_noisy.png"
    create_high_entropy_image(tc3)
    r3 = generate_report(tc3, "reports")

    print(f"\n[+] All 3 test cases completed. Reports saved in reports/")
    print(f"[+] Run completed at: {datetime.now().isoformat()}")
    print(f"[+] Roll No: {ROLL_NUMBER}\n")


if __name__ == "__main__":
    main()
