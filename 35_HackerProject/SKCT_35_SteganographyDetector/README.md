# Steganography Detector — SKCT Roll No. 35

**Student:** Priyadharshan  
**Roll Number:** 35  
**Project:** Steganography Detector  
**Category:** Digital Forensics / Covert Channel Analysis  
**Repo:** `hacker-skct-35`

---

## Overview

A Python-based steganography detection tool that analyses image files for signs of hidden data. Uses four independent detection methods:

- **LSB Analysis** — Measures how random the least significant bits of pixel values are
- **Chi-Square Test** — Detects the statistical equalisation of even/odd pixel pairs that LSB embedding causes
- **Entropy Analysis** — Shannon entropy per channel; near-maximum entropy suggests noise/hidden payload
- **Metadata & String Extraction** — EXIF inspection and raw ASCII string recovery from file bytes

---

## Lab Environment

| Component | Detail |
|-----------|--------|
| Host OS | Kali Linux 2024.1 (VM) |
| Hypervisor | VirtualBox 7.x |
| Python | 3.11+ |
| Dependencies | pillow, numpy |

---

## Setup

```bash
git clone https://github.com/priyadharshan-vadivel/hacker-skct-35
cd hacker-skct-35

pip install -r requirements.txt
```

---

## Usage

### Run the full pipeline (recommended)
```bash
python setup_lab.py
python run_tool.py
python analyze_results.py
```

### Analyse a specific image
```bash
python code/tool_main.py analyse path/to/image.png --output-dir reports/
```

### Analyse multiple images
```bash
python code/tool_main.py analyse img1.png img2.jpg img3.bmp --output-dir reports/
```

### Generate and run demo test cases
```bash
python code/tool_main.py demo --output-dir demo_output/
```

---

## Test Cases

| # | Image Type | Expected Verdict |
|---|-----------|-----------------|
| 1 | Clean gradient image | CLEAN |
| 2 | LSB steg image (embedded message) | HIGH / MEDIUM |
| 3 | Random noise image | HIGH entropy |

---

## Output

Each analysis produces a JSON report in the output directory:

```
reports/
  report_tc1_clean_35.json
  report_tc2_steg_35.json
  report_tc3_noisy_35.json
```

---

## File Structure

```
SKCT_35_SteganographyDetector/
├── code/
│   ├── tool_main.py          # Primary detection engine
│   └── helper_modules/
│       └── steg_utils.py     # Utility functions
├── notebooks/
│   └── demo.ipynb            # Jupyter demo
├── screenshots/              # Tool output screenshots
├── reports/                  # Generated JSON reports
├── report/
│   └── report.pdf            # 2-page project report
├── setup_lab.py              # Stage 1 pipeline
├── run_tool.py               # Stage 2 pipeline
├── analyze_results.py        # Stage 3 pipeline
├── pipeline_35.yml           # Pipeline definition
├── requirements.txt
├── submission_form.txt
└── README.md
```

---

## Ethical Note

All testing performed on locally generated synthetic images within an isolated VM environment. No real-world systems or third-party images were analysed without permission.
