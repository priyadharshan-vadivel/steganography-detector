# student_name: Priyadharshan
# roll_number: 35

"""
setup_lab.py  — Stage 1 of 3
Installs dependencies and creates the lab directory structure.
"""

import os
import sys
import subprocess
from datetime import datetime

ROLL_NUMBER = "35"

print(f"[ROLL NO: {ROLL_NUMBER}] setup_lab.py started at {datetime.now().isoformat()}")


def run(cmd, desc=""):
    print(f"[*] {desc or cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] Error: {result.stderr.strip()}")
    else:
        print(f"[+] Done")
    return result.returncode == 0


def main():
    print("\n[*] Stage 1: Lab Setup — Steganography Detector")
    print(f"[*] Timestamp: {datetime.now()}\n")

    # Create directories
    dirs = [
        "demo_output",
        "reports",
        "screenshots",
    ]
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        print(f"[+] Directory ready: {d}/")

    # Install Python dependencies
    print("\n[*] Installing Python dependencies...")
    run("pip install pillow numpy --quiet", "Installing pillow and numpy")

    # Verify imports
    try:
        from PIL import Image
        import numpy as np
        print("[+] pillow and numpy imported successfully")
    except ImportError as e:
        print(f"[!] Import failed: {e}")
        sys.exit(1)

    print(f"\n[+] Lab setup complete. Roll No: {ROLL_NUMBER}")
    print(f"[+] Finished at: {datetime.now().isoformat()}\n")


if __name__ == "__main__":
    main()
