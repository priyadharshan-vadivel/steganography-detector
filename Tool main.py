# student_name: [Your Name]
# roll_number: 35
# project_name: SteganographyDetector
# date: 2025-04-01

"""
Steganography Detector - Roll No. 35
Detects hidden data embedded in image files using multiple analysis techniques:
  - LSB (Least Significant Bit) analysis
  - Chi-square statistical test
  - Image histogram analysis
  - Metadata inspection
  - File size anomaly detection
"""

import os
import sys
import math
import json
import struct
import hashlib
import argparse
import datetime
from pathlib import Path
from collections import Counter

try:
    from PIL import Image
    import numpy as np
except ImportError:
    print("Missing dependencies. Run: pip install pillow numpy")
    sys.exit(1)

# ─────────────────────────────────────────────
#  Banner
# ─────────────────────────────────────────────

BANNER = r"""
╔══════════════════════════════════════════════════╗
║        Steganography Detector v1.0               ║
║        Roll No. 35 | SKCT_35_SteganographyDetector ║
╚══════════════════════════════════════════════════╝
"""

# ─────────────────────────────────────────────
#  Utility helpers
# ─────────────────────────────────────────────

def timestamp() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str, level: str = "INFO") -> None:
    print(f"[{timestamp()}] [{level}] {msg}")


def section(title: str) -> None:
    print(f"\n{'─'*50}")
    print(f"  {title}")
    print(f"{'─'*50}")


# ─────────────────────────────────────────────
#  1. LSB Analysis
# ─────────────────────────────────────────────

def extract_lsbs(img_array: "np.ndarray") -> "np.ndarray":
    """Extract the least significant bit of every channel value."""
    return img_array & 1


def lsb_randomness_score(img_array: "np.ndarray") -> dict:
    """
    Measure how random the LSB plane is.
    A natural image has a non-uniform LSB distribution (~45-55% ones).
    An LSB-steganographic image will push this toward exactly 50%.
    """
    lsbs = extract_lsbs(img_array).flatten()
    total = len(lsbs)
    ones = int(np.sum(lsbs))
    zeros = total - ones
    ratio = ones / total if total > 0 else 0

    # Ideal stego pushes ratio very close to 0.5
    deviation = abs(ratio - 0.5)
    suspicious = deviation < 0.01   # within 1% of 0.5 → very suspicious

    return {
        "total_lsb_pixels": total,
        "ones": ones,
        "zeros": zeros,
        "ones_ratio": round(ratio, 6),
        "deviation_from_0.5": round(deviation, 6),
        "suspicious": suspicious,
        "verdict": "SUSPICIOUS (near-perfect 50/50 LSB split)" if suspicious
                   else "CLEAN (natural LSB distribution)"
    }


def estimate_lsb_capacity(img_array: "np.ndarray") -> dict:
    """Estimate how many bytes could be hidden in LSB plane."""
    h, w, c = img_array.shape
    total_bits = h * w * c
    capacity_bytes = total_bits // 8
    return {
        "image_pixels": h * w,
        "channels": c,
        "lsb_capacity_bits": total_bits,
        "lsb_capacity_bytes": capacity_bytes,
        "lsb_capacity_kb": round(capacity_bytes / 1024, 2),
    }


# ─────────────────────────────────────────────
#  2. Chi-Square Test
# ─────────────────────────────────────────────

def chi_square_test(img_array: "np.ndarray") -> dict:
    """
    RS Chi-square attack on the LSB plane.
    Compares observed byte-pair frequencies against expected.
    p-value < 0.05 → statistically significant anomaly → stego likely.
    """
    flat = img_array.flatten().astype(int)

    # Pair up consecutive values: (even, odd) buckets
    pairs = [(flat[i], flat[i + 1]) for i in range(0, len(flat) - 1, 2)]

    observed = Counter()
    for a, b in pairs:
        key = (min(a, b) // 2) * 2   # round down to even
        observed[key] += 1

    # Expected: each even/odd pair should be equally likely
    total_pairs = len(pairs)
    expected_per_bucket = total_pairs / 128  # 256 values → 128 pairs

    chi2 = 0.0
    for bucket in range(0, 256, 2):
        o = observed.get(bucket, 0)
        e = expected_per_bucket
        if e > 0:
            chi2 += (o - e) ** 2 / e

    # Degrees of freedom = 127, critical value at p=0.05 ≈ 157.8
    DOF = 127
    CRITICAL_VALUE = 157.8

    suspicious = chi2 < CRITICAL_VALUE   # low chi2 = too uniform = stego

    return {
        "chi2_statistic": round(chi2, 4),
        "degrees_of_freedom": DOF,
        "critical_value_p005": CRITICAL_VALUE,
        "suspicious": suspicious,
        "verdict": f"SUSPICIOUS (chi2={chi2:.2f} < {CRITICAL_VALUE} → uniform LSB pairs)"
                   if suspicious
                   else f"CLEAN (chi2={chi2:.2f} > {CRITICAL_VALUE} → natural variation)"
    }


# ─────────────────────────────────────────────
#  3. Histogram Analysis
# ─────────────────────────────────────────────

def histogram_analysis(img_array: "np.ndarray") -> dict:
    """
    Analyse per-channel pixel value histograms.
    LSB embedding creates characteristic 'comb' patterns where
    adjacent bins have unusually similar counts.
    """
    results = {}
    channel_names = ["Red", "Green", "Blue"] if img_array.ndim == 3 else ["Gray"]

    comb_scores = []
    for i, name in enumerate(channel_names):
        channel = img_array[:, :, i] if img_array.ndim == 3 else img_array
        hist, _ = np.histogram(channel.flatten(), bins=256, range=(0, 256))

        # Comb score: average difference between adjacent even/odd bins
        even_bins = hist[0::2]
        odd_bins  = hist[1::2]
        comb_score = float(np.mean(np.abs(even_bins.astype(float) - odd_bins.astype(float))))
        comb_scores.append(comb_score)

        results[name] = {
            "mean_pixel": round(float(np.mean(channel)), 2),
            "std_pixel":  round(float(np.std(channel)), 2),
            "comb_score": round(comb_score, 4),
        }

    avg_comb = float(np.mean(comb_scores))
    suspicious = avg_comb < 5.0   # very low comb score = suspiciously flat

    results["overall"] = {
        "average_comb_score": round(avg_comb, 4),
        "suspicious": suspicious,
        "verdict": "SUSPICIOUS (flat comb histogram pattern)" if suspicious
                   else "CLEAN (natural histogram variation)"
    }
    return results


# ─────────────────────────────────────────────
#  4. Metadata Inspection
# ─────────────────────────────────────────────

def inspect_metadata(image_path: str, img: "Image.Image") -> dict:
    """Extract and flag suspicious EXIF / image metadata."""
    meta = {
        "format": img.format,
        "mode": img.mode,
        "size": img.size,
        "info_keys": list(img.info.keys()),
    }

    # EXIF data
    exif_data = {}
    try:
        raw_exif = img._getexif()
        if raw_exif:
            for tag_id, value in raw_exif.items():
                exif_data[str(tag_id)] = str(value)[:120]  # truncate long values
    except (AttributeError, Exception):
        pass
    meta["exif_fields"] = len(exif_data)
    meta["exif_sample"] = dict(list(exif_data.items())[:5])

    # File hash
    with open(image_path, "rb") as f:
        data = f.read()
    meta["md5"] = hashlib.md5(data).hexdigest()
    meta["sha256"] = hashlib.sha256(data).hexdigest()

    # PNG chunks (extra hidden data often in tEXt / zTXt chunks)
    suspicious_chunks = []
    if img.format == "PNG":
        for key in img.info:
            if key not in ("dpi", "aspect", "gamma", "transparency", "icc_profile", "srgb"):
                suspicious_chunks.append(key)
    meta["suspicious_png_chunks"] = suspicious_chunks
    meta["chunk_suspicious"] = len(suspicious_chunks) > 0

    return meta


# ─────────────────────────────────────────────
#  5. File Size Anomaly
# ─────────────────────────────────────────────

def file_size_anomaly(image_path: str, img: "Image.Image", img_array: "np.ndarray") -> dict:
    """
    Compare actual file size to expected compressed size.
    A much larger-than-expected file may contain appended data.
    """
    actual_size = os.path.getsize(image_path)
    h, w = img_array.shape[:2]
    channels = img_array.shape[2] if img_array.ndim == 3 else 1
    raw_size = h * w * channels

    # Typical JPEG compression ratio 10:1, PNG ~2:1
    fmt = (img.format or "").upper()
    expected_ratio = 10 if fmt == "JPEG" else 2
    expected_size = raw_size // expected_ratio

    ratio = actual_size / raw_size if raw_size > 0 else 1
    suspicious = actual_size > raw_size * 0.9   # near or above uncompressed = anomalous

    return {
        "actual_file_size_bytes": actual_size,
        "raw_uncompressed_bytes": raw_size,
        "compression_ratio": round(raw_size / actual_size, 2) if actual_size > 0 else 0,
        "suspicious": suspicious,
        "verdict": "SUSPICIOUS (file unexpectedly large — possible appended data)"
                   if suspicious else "CLEAN (normal compression ratio)"
    }


# ─────────────────────────────────────────────
#  6. Entropy Analysis
# ─────────────────────────────────────────────

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def entropy_analysis(image_path: str) -> dict:
    """
    High entropy in file tail region can indicate hidden encrypted payload.
    Encrypted / compressed data has entropy close to 8 bits/byte.
    """
    with open(image_path, "rb") as f:
        raw = f.read()

    full_entropy = entropy(raw)

    # Check last 10% of file
    tail_start = max(0, int(len(raw) * 0.9))
    tail = raw[tail_start:]
    tail_entropy = entropy(tail) if tail else 0.0

    suspicious = tail_entropy > 7.8   # near-maximum entropy in tail

    return {
        "full_file_entropy": round(full_entropy, 4),
        "tail_entropy_last_10pct": round(tail_entropy, 4),
        "suspicious": suspicious,
        "verdict": "SUSPICIOUS (near-max entropy in file tail — possible encrypted payload)"
                   if suspicious else "CLEAN (normal entropy distribution)"
    }


# ─────────────────────────────────────────────
#  Master Scanner
# ─────────────────────────────────────────────

def scan_image(image_path: str, verbose: bool = True) -> dict:
    """Run all detection modules on a single image file."""
    print(BANNER)
    log(f"Roll No.: 35")
    log(f"Scanning: {image_path}")

    if not os.path.isfile(image_path):
        log(f"File not found: {image_path}", "ERROR")
        sys.exit(1)

    # Load image
    try:
        img = Image.open(image_path).convert("RGB")
    except Exception as e:
        log(f"Cannot open image: {e}", "ERROR")
        sys.exit(1)

    img_array = np.array(img)

    results = {
        "roll_number": 35,
        "timestamp": timestamp(),
        "file": image_path,
        "file_size_bytes": os.path.getsize(image_path),
        "image_dimensions": f"{img.size[0]}x{img.size[1]}",
        "format": img.format,
    }

    # ── Module 1: LSB Analysis
    section("Module 1: LSB Analysis")
    lsb_result = lsb_randomness_score(img_array)
    cap_result  = estimate_lsb_capacity(img_array)
    if verbose:
        print(json.dumps({**lsb_result, **cap_result}, indent=2))
    results["lsb_analysis"] = {**lsb_result, **cap_result}

    # ── Module 2: Chi-Square Test
    section("Module 2: Chi-Square Statistical Test")
    chi_result = chi_square_test(img_array)
    if verbose:
        print(json.dumps(chi_result, indent=2))
    results["chi_square"] = chi_result

    # ── Module 3: Histogram Analysis
    section("Module 3: Histogram Analysis")
    hist_result = histogram_analysis(img_array)
    if verbose:
        print(json.dumps(hist_result, indent=2))
    results["histogram"] = hist_result

    # ── Module 4: Metadata Inspection
    section("Module 4: Metadata Inspection")
    meta_result = inspect_metadata(image_path, img)
    if verbose:
        print(json.dumps(meta_result, indent=2))
    results["metadata"] = meta_result

    # ── Module 5: File Size Anomaly
    section("Module 5: File Size Anomaly Detection")
    size_result = file_size_anomaly(image_path, img, img_array)
    if verbose:
        print(json.dumps(size_result, indent=2))
    results["file_size_anomaly"] = size_result

    # ── Module 6: Entropy Analysis
    section("Module 6: Entropy Analysis")
    entr_result = entropy_analysis(image_path)
    if verbose:
        print(json.dumps(entr_result, indent=2))
    results["entropy"] = entr_result

    # ── Final Verdict
    section("FINAL VERDICT")
    flags = [
        results["lsb_analysis"]["suspicious"],
        results["chi_square"]["suspicious"],
        results["histogram"]["overall"]["suspicious"],
        results["metadata"]["chunk_suspicious"],
        results["file_size_anomaly"]["suspicious"],
        results["entropy"]["suspicious"],
    ]
    flag_count = sum(flags)
    module_names = [
        "LSB Analysis",
        "Chi-Square Test",
        "Histogram Analysis",
        "Metadata (suspicious chunks)",
        "File Size Anomaly",
        "Entropy Analysis",
    ]

    print(f"\n  {'Module':<35} {'Result'}")
    print(f"  {'─'*35} {'─'*10}")
    for name, flag in zip(module_names, flags):
        status = "⚠  SUSPICIOUS" if flag else "✓  CLEAN"
        print(f"  {name:<35} {status}")

    if flag_count >= 3:
        verdict = "HIGH RISK — Steganographic content likely detected"
    elif flag_count >= 1:
        verdict = "MEDIUM RISK — Some anomalies detected, manual review recommended"
    else:
        verdict = "LOW RISK — No significant steganographic indicators found"

    print(f"\n  Flags triggered : {flag_count} / {len(flags)}")
    print(f"  Overall verdict : {verdict}\n")

    results["flags_triggered"] = flag_count
    results["overall_verdict"] = verdict
    return results


# ─────────────────────────────────────────────
#  Batch Scanner
# ─────────────────────────────────────────────

def scan_directory(directory: str, extensions: tuple = (".png", ".jpg", ".jpeg", ".bmp")) -> list:
    """Scan all images in a directory."""
    log(f"Roll No.: 35 | Batch scan: {directory}")
    paths = [str(p) for p in Path(directory).rglob("*") if p.suffix.lower() in extensions]
    if not paths:
        log("No image files found.", "WARN")
        return []

    log(f"Found {len(paths)} image(s) to scan.")
    all_results = []
    for path in paths:
        result = scan_image(path, verbose=False)
        all_results.append(result)
        risk = result["overall_verdict"].split("—")[0].strip()
        print(f"  {os.path.basename(path):<40} → {risk}")

    return all_results


# ─────────────────────────────────────────────
#  Save Report
# ─────────────────────────────────────────────

def save_report(result: dict, output_path: str) -> None:
    with open(output_path, "w") as f:
        json.dump(result, f, indent=2)
    log(f"Report saved → {output_path}")


# ─────────────────────────────────────────────
#  CLI Entry Point
# ─────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Steganography Detector — Roll No. 35",
        formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="command")

    # scan single file
    scan_p = sub.add_parser("scan", help="Scan a single image file")
    scan_p.add_argument("image", help="Path to image file")
    scan_p.add_argument("--output", "-o", help="Save JSON report to this path")
    scan_p.add_argument("--quiet", "-q", action="store_true", help="Suppress verbose module output")

    # batch scan directory
    batch_p = sub.add_parser("batch", help="Scan all images in a directory")
    batch_p.add_argument("directory", help="Path to directory")
    batch_p.add_argument("--output", "-o", help="Save combined JSON report to this path")

    # demo mode — generate a test image and scan it
    sub.add_parser("demo", help="Run a self-contained demo (generates test images)")

    return parser.parse_args()


# ─────────────────────────────────────────────
#  Demo Mode — generates test images in-place
# ─────────────────────────────────────────────

def _embed_lsb(img_array: "np.ndarray", message: str) -> "np.ndarray":
    """Embed a text message into LSBs (for demo purposes only)."""
    bits = ''.join(f"{ord(c):08b}" for c in message) + '00000000'
    flat = img_array.flatten().copy()
    for i, bit in enumerate(bits):
        if i >= len(flat):
            break
        flat[i] = (flat[i] & ~1) | int(bit)
    return flat.reshape(img_array.shape)


def run_demo():
    """Generate clean and stego images, then scan both."""
    import tempfile
    log("Roll No.: 35 | Running demo mode")

    tmp = tempfile.mkdtemp()

    # Test case 1 — clean image (random noise)
    clean_path = os.path.join(tmp, "clean_image.png")
    rng = np.random.default_rng(42)
    clean_arr = rng.integers(0, 256, (256, 256, 3), dtype=np.uint8)
    Image.fromarray(clean_arr).save(clean_path)
    log(f"Test case 1: Clean image → {clean_path}")
    scan_image(clean_path)

    # Test case 2 — LSB-stego image
    stego_path = os.path.join(tmp, "stego_image.png")
    stego_arr = _embed_lsb(clean_arr.copy(), "HIDDEN_SECRET_MESSAGE_35" * 200)
    Image.fromarray(stego_arr).save(stego_path)
    log(f"Test case 2: Stego image → {stego_path}")
    scan_image(stego_path)

    # Test case 3 — real-world style gradient image
    grad_path = os.path.join(tmp, "gradient_image.png")
    x = np.linspace(0, 255, 256, dtype=np.uint8)
    grad_arr = np.stack([np.tile(x, (256, 1)),
                         np.tile(x[:, None], (1, 256)),
                         np.full((256, 256), 128, dtype=np.uint8)], axis=-1)
    Image.fromarray(grad_arr).save(grad_path)
    log(f"Test case 3: Gradient image → {grad_path}")
    scan_image(grad_path)

    log("Demo complete.")


# ─────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────

def main():
    print(f"\n[{timestamp()}] Roll No.: 35 | Steganography Detector started")
    args = parse_args()

    if args.command == "scan":
        result = scan_image(args.image, verbose=not args.quiet)
        if args.output:
            save_report(result, args.output)

    elif args.command == "batch":
        results = scan_directory(args.directory)
        if args.output and results:
            save_report(results, args.output)

    elif args.command == "demo":
        run_demo()

    else:
        print(BANNER)
        print("Usage:")
        print("  python tool_main.py scan <image_path> [--output report.json]")
        print("  python tool_main.py batch <directory>  [--output report.json]")
        print("  python tool_main.py demo")
        print()


if __name__ == "__main__":
    main()
