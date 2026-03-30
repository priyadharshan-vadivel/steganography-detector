# student_name: Priyadharshan
# roll_number: 35
# project_name: Steganography Detector
# date: 2025-04-01

"""
SKCT_35_SteganographyDetector - tool_main.py
Detects hidden data in images using LSB analysis, chi-square test,
entropy analysis, and metadata inspection.
"""

import os
import sys
import math
import json
import argparse
import hashlib
import struct
from datetime import datetime
from collections import Counter

try:
    from PIL import Image
    import numpy as np
except ImportError:
    print("[!] Missing dependencies. Run: pip install pillow numpy")
    sys.exit(1)

ROLL_NUMBER = "35"
PROJECT_NAME = "Steganography Detector"
BANNER = r"""
 ____  _                   ____       _            _             
/ ___|| |_ ___  __ _  __ _|  _ \  ___| |_ ___  ___| |_ ___  _ __ 
\___ \| __/ _ \/ _` |/ _` | | | |/ _ \ __/ _ \/ __| __/ _ \| '__|
 ___) | ||  __/ (_| | (_| | |_| |  __/ ||  __/ (__| || (_) | |   
|____/ \__\___|\__, |\__,_|____/ \___|\__\___|\___|\__\___/|_|   
               |___/                                              
  SKCT Roll No. 35 — Priyadharshan
"""


def print_header():
    print(BANNER)
    print(f"[*] Roll Number  : {ROLL_NUMBER}")
    print(f"[*] Timestamp    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Tool         : {PROJECT_NAME}")
    print("-" * 60)


# ──────────────────────────────────────────────
#  ANALYSIS MODULES
# ──────────────────────────────────────────────

def load_image(path: str):
    """Load image and convert to numpy array."""
    img = Image.open(path).convert("RGB")
    arr = np.array(img)
    return img, arr


def lsb_analysis(arr: np.ndarray) -> dict:
    """
    Extract LSBs from every channel and measure
    how random the bit distribution is.
    """
    results = {}
    channels = {"R": arr[:, :, 0], "G": arr[:, :, 1], "B": arr[:, :, 2]}
    for ch, data in channels.items():
        lsbs = data.flatten() & 1
        ones = int(np.sum(lsbs))
        zeros = len(lsbs) - ones
        ratio = ones / len(lsbs) if len(lsbs) else 0
        # Randomness: 0.5 ratio = highly suspicious
        deviation = abs(ratio - 0.5)
        results[ch] = {
            "ones": ones,
            "zeros": zeros,
            "ratio": round(ratio, 4),
            "deviation_from_random": round(deviation, 4),
            "suspicious": deviation < 0.02,
        }
    return results


def chi_square_test(arr: np.ndarray) -> dict:
    """
    RS / chi-square based steg detection per channel.
    A near-uniform byte distribution in LSBs is a tell-tale sign.
    """
    results = {}
    channels = {"R": arr[:, :, 0], "G": arr[:, :, 1], "B": arr[:, :, 2]}
    for ch, data in channels.items():
        flat = data.flatten().astype(int)
        # Group even/odd byte pairs
        even_vals = flat[flat % 2 == 0]
        odd_vals = flat[flat % 2 == 1]

        observed = np.bincount(flat, minlength=256).astype(float)
        # Expected if image were modified: pairs would equalise
        expected = np.zeros(256)
        for i in range(0, 256, 2):
            avg = (observed[i] + observed[i + 1]) / 2
            expected[i] = avg
            expected[i + 1] = avg

        # Chi-square statistic
        with np.errstate(divide="ignore", invalid="ignore"):
            chi2 = np.where(expected > 0, (observed - expected) ** 2 / expected, 0)
        chi2_stat = float(np.sum(chi2))
        # Heuristic: low chi2 → pairs are nearly equal → steg likely
        results[ch] = {
            "chi2_statistic": round(chi2_stat, 2),
            "suspicious": chi2_stat < 300,
        }
    return results


def entropy_analysis(arr: np.ndarray) -> dict:
    """Shannon entropy per channel. High entropy ≈ random noise ≈ possible steg."""
    results = {}
    channels = {"R": arr[:, :, 0], "G": arr[:, :, 1], "B": arr[:, :, 2]}
    for ch, data in channels.items():
        flat = data.flatten()
        counts = np.bincount(flat, minlength=256)
        total = len(flat)
        probs = counts / total
        entropy = -sum(p * math.log2(p) for p in probs if p > 0)
        results[ch] = {
            "entropy": round(entropy, 4),
            "max_possible": 8.0,
            "suspicious": entropy > 7.5,
        }
    return results


def metadata_analysis(img: Image.Image, path: str) -> dict:
    """Extract EXIF and file metadata."""
    info = {
        "filename": os.path.basename(path),
        "format": img.format,
        "mode": img.mode,
        "size": img.size,
        "file_size_bytes": os.path.getsize(path),
    }
    exif_data = {}
    try:
        raw_exif = img._getexif()
        if raw_exif:
            for tag, val in raw_exif.items():
                exif_data[str(tag)] = str(val)[:80]
    except Exception:
        pass
    info["exif_fields"] = len(exif_data)
    info["exif"] = exif_data
    return info


def file_hash(path: str) -> dict:
    """Compute MD5 and SHA256 of the file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}


def string_extraction(path: str, min_len: int = 5) -> list:
    """
    Extract printable ASCII strings from raw file bytes —
    similar to what binwalk / strings does.
    """
    with open(path, "rb") as f:
        raw = f.read()
    strings_found = []
    current = []
    for byte in raw:
        if 32 <= byte <= 126:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings_found.append("".join(current))
            current = []
    return strings_found[:50]   # top 50


def verdict(lsb: dict, chi: dict, ent: dict) -> str:
    """Aggregate suspicion flags into a verdict."""
    flags = 0
    for ch in ["R", "G", "B"]:
        if lsb[ch]["suspicious"]:
            flags += 1
        if chi[ch]["suspicious"]:
            flags += 1
        if ent[ch]["suspicious"]:
            flags += 1
    if flags >= 7:
        return "HIGH — Very likely contains hidden data"
    elif flags >= 4:
        return "MEDIUM — Possible steganography detected"
    elif flags >= 1:
        return "LOW — Minor anomalies; inconclusive"
    else:
        return "CLEAN — No steganographic indicators found"


# ──────────────────────────────────────────────
#  REPORT GENERATION
# ──────────────────────────────────────────────

def generate_report(path: str, output_dir: str = ".") -> str:
    """Run all analysis modules and produce a JSON report."""
    print(f"\n[*] Analysing: {path}")
    img, arr = load_image(path)

    report = {
        "roll_number": ROLL_NUMBER,
        "tool": PROJECT_NAME,
        "timestamp": datetime.now().isoformat(),
        "target": path,
        "hashes": file_hash(path),
        "metadata": metadata_analysis(img, path),
        "lsb_analysis": lsb_analysis(arr),
        "chi_square": chi_square_test(arr),
        "entropy": entropy_analysis(arr),
        "extracted_strings_sample": string_extraction(path),
    }
    report["verdict"] = verdict(report["lsb_analysis"], report["chi_square"], report["entropy"])

    # Print summary
    print(f"\n{'='*60}")
    print(f"  VERDICT: {report['verdict']}")
    print(f"{'='*60}")
    print(f"  MD5     : {report['hashes']['md5']}")
    print(f"  SHA256  : {report['hashes']['sha256']}")
    print(f"\n  [LSB Analysis]")
    for ch, v in report["lsb_analysis"].items():
        flag = "⚠ SUSPICIOUS" if v["suspicious"] else "OK"
        print(f"    {ch}: ratio={v['ratio']}  deviation={v['deviation_from_random']}  [{flag}]")
    print(f"\n  [Chi-Square]")
    for ch, v in report["chi_square"].items():
        flag = "⚠ SUSPICIOUS" if v["suspicious"] else "OK"
        print(f"    {ch}: chi2={v['chi2_statistic']}  [{flag}]")
    print(f"\n  [Entropy]")
    for ch, v in report["entropy"].items():
        flag = "⚠ SUSPICIOUS" if v["suspicious"] else "OK"
        print(f"    {ch}: entropy={v['entropy']}/8.0  [{flag}]")
    print(f"\n  [Metadata]")
    meta = report["metadata"]
    print(f"    Format: {meta['format']}  Mode: {meta['mode']}  Size: {meta['size']}")
    print(f"    File size: {meta['file_size_bytes']} bytes  EXIF fields: {meta['exif_fields']}")
    print(f"\n  [Extracted Strings — top {len(report['extracted_strings_sample'])}]")
    for s in report["extracted_strings_sample"][:10]:
        print(f"    {s}")
    print()

    # Save JSON
    basename = os.path.splitext(os.path.basename(path))[0]
    out_path = os.path.join(output_dir, f"report_{basename}_{ROLL_NUMBER}.json")
    def convert(o):
        if isinstance(o, dict):
            return {k: convert(v) for k, v in o.items()}
        elif isinstance(o, list):
            return [convert(i) for i in o]
        elif hasattr(o, "item"):
            return o.item()
        return o
    with open(out_path, "w") as f:
        json.dump(convert(report), f, indent=2)
    print(f"[+] Report saved: {out_path}")
    return out_path


# ──────────────────────────────────────────────
#  DEMO IMAGE GENERATORS (for test cases)
# ──────────────────────────────────────────────

def create_clean_image(path: str, size=(256, 256)):
    """Generate a clean sky-gradient image that mimics natural photo statistics."""
    arr = np.zeros((*size, 3), dtype=np.uint8)
    np.random.seed(99)
    for i in range(size[0]):
        # Sky gradient: darker blue at top, lighter near horizon
        base_r = int(100 + (i / size[0]) * 100)
        base_g = int(140 + (i / size[0]) * 80)
        base_b = int(200 + (i / size[0]) * 40)
        for j in range(size[1]):
            noise_r = np.random.randint(-8, 8)
            noise_g = np.random.randint(-8, 8)
            noise_b = np.random.randint(-6, 6)
            arr[i, j] = [
                min(255, max(0, base_r + noise_r)),
                min(255, max(0, base_g + noise_g)),
                min(255, max(0, base_b + noise_b)),
            ]
    Image.fromarray(arr).save(path)
    print(f"[+] Clean test image created: {path}")


def create_lsb_steg_image(path: str, secret: str, size=(256, 256)):
    """
    Embed a secret message using LSB steganography.
    This simulates an image created by a steganography tool.
    """
    arr = np.zeros((*size, 3), dtype=np.uint8)
    for i in range(size[0]):
        for j in range(size[1]):
            arr[i, j] = [i % 256, j % 256, (i + j) % 256]

    # Convert secret to bits
    bits = []
    for ch in secret:
        b = format(ord(ch), "08b")
        bits.extend([int(x) for x in b])
    # Terminator
    bits.extend([0] * 16)

    flat = arr.flatten()
    for idx, bit in enumerate(bits):
        if idx >= len(flat):
            break
        flat[idx] = (flat[idx] & 0xFE) | bit
    arr = flat.reshape((*size, 3))
    Image.fromarray(arr.astype(np.uint8)).save(path)
    print(f"[+] LSB steg image created: {path}  (message: '{secret}')")


def create_high_entropy_image(path: str, size=(256, 256)):
    """Generate image with random pixels — simulates noisy/compressed steg."""
    np.random.seed(42)
    arr = np.random.randint(0, 256, (*size, 3), dtype=np.uint8)
    Image.fromarray(arr).save(path)
    print(f"[+] High-entropy test image created: {path}")


# ──────────────────────────────────────────────
#  CLI
# ──────────────────────────────────────────────

def main():
    print_header()
    parser = argparse.ArgumentParser(
        description="Steganography Detector — SKCT Roll No. 35"
    )
    sub = parser.add_subparsers(dest="command")

    # analyse
    p_analyse = sub.add_parser("analyse", help="Analyse one or more images")
    p_analyse.add_argument("images", nargs="+", help="Image file paths")
    p_analyse.add_argument("--output-dir", default=".", help="Directory to save JSON reports")

    # demo
    p_demo = sub.add_parser("demo", help="Generate demo test images and analyse them")
    p_demo.add_argument("--output-dir", default="demo_output", help="Output directory")

    args = parser.parse_args()

    if args.command == "analyse":
        os.makedirs(args.output_dir, exist_ok=True)
        for img_path in args.images:
            if not os.path.isfile(img_path):
                print(f"[!] File not found: {img_path}")
                continue
            generate_report(img_path, args.output_dir)

    elif args.command == "demo":
        os.makedirs(args.output_dir, exist_ok=True)
        clean = os.path.join(args.output_dir, "clean_image.png")
        steg = os.path.join(args.output_dir, "steg_image.png")
        noisy = os.path.join(args.output_dir, "noisy_image.png")

        print("\n[*] Creating test images...")
        create_clean_image(clean)
        create_lsb_steg_image(steg, "SKCT_35_SECRET_PAYLOAD_PRIYADHARSHAN")
        create_high_entropy_image(noisy)

        print("\n[*] Running analysis on all 3 test images...\n")
        for img_path in [clean, steg, noisy]:
            generate_report(img_path, args.output_dir)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
