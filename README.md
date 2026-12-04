![yara-threat-defense-engine](assets/hero-banner.svg)

# YARA Threat Defense Engine 🛡️

[![CI](https://github.com/Ethan-da-Tech-Wizard/yara-threat-defense-engine/actions/workflows/yara-ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/yara-threat-defense-engine/actions/workflows/yara-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Dependencies: Offline-First | Python + YARA](https://img.shields.io/badge/Dependencies-Offline--First%20%7C%20Python%20%2B%20YARA-brightgreen.svg)](pyproject.toml)
[![AI Safety: GGUF Model Header Scanner](https://img.shields.io/badge/AI%20Safety-GGUF%20Model%20Header%20Scanner-purple.svg)](#why-use-this-plain-english)
[![Python: 3.10--3.13](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-brightgreen.svg)](https://docs.python.org/3/)
[![Rule 16 Compliant](https://img.shields.io/badge/Comment_Density-%E2%89%A525%25-gold.svg)](MAGI_BIBLE.md)
[![Magi Bible Verified](https://img.shields.io/badge/Magi_Bible-Verified-purple.svg)](MAGI_BIBLE.md)

A high-assurance, offline-first threat scanning engine combining curated Ahead-of-Time (AOT) YARA rule compilation with ClamAV antivirus verification, event debouncing, and cryptographic forensic receipts.

> *"I have a passion for coding with the help of AI to solve problems and to create things for fun because I can. To make that work at scale, AI agents need solid engineering foundations, deep documentation, and rigorous boundaries."*  
> — **Ethan (TWU LLC)**

---

## Why Use This? (Plain English)

* **Inspect Downloads & Local AI Models Offline:** Scans incoming files, USB drives, and local `.gguf` AI model files (including GGUF header verification) completely offline before you open or load them.
* **Dual-Engine Safety Sandbox:** Combines **ClamAV** antivirus signatures with Ahead-of-Time compiled **YARA** rules inside a non-executable staging sandbox so untrusted files can never run during inspection.
* **Zero Cloud Uploads or Telemetry:** Runs 100% locally with zero third-party Python `pip` dependencies, producing tamper-evident SHA-256 JSON forensic receipts and strict fail-closed exit codes.

---

## 30-Second Quickstart

```sh
# 1. Clone the repository
git clone https://github.com/Ethan-da-Tech-Wizard/yara-threat-defense-engine.git
cd yara-threat-defense-engine

# 2. Run the full verification & test suite via the launcher
./launch.sh test

# 3. Run an instant demo scan of the local scripts directory
./launch.sh

# 4. Scan any file, download folder, or .gguf model with JSON output
./launch.sh scan /path/to/target --json
```

> **Note:** For live signature matching, install `yara` and `clamav` via your OS package manager (see [Requirements](#requirements) below). Missing engines fail closed (`COULD-NOT-SCAN`) rather than reporting a false clean result.

---

## Architecture: Multi-Engine Isolation & Forensic Verification

```mermaid
flowchart TD
    subgraph Inputs ["Input Channels"]
        CLI["CLI Command (scan / status)"]
        FS["File Watcher / inotify Event"]
        USB["Removable Media Sentinel"]
    end

    subgraph Vetting ["Cryptographic & AST Integrity Gate"]
        VET["twu_yara_vet.py verify"]
        MAN["MANIFEST.json (SHA-256 Hashes)"]
        YARAC["yarac Ahead-of-Time AST Compiler"]
        MAN --> VET
        VET --> YARAC
    end

    subgraph Execution ["Dual-Engine Scanning Subsystems"]
        YARA["YARA Engine (Compiled AST Rules)"]
        CLAM["ClamAV Daemon / Standalone Engine"]
        STAGE["Non-Executable Staging Sandbox"]
    end

    subgraph Synthesis ["Verdict Synthesis & Forensic Receipts"]
        SYNTH["Verdict Synthesis Matrix"]
        RECEIPT["Atomic Forensic JSON Receipt"]
        EXIT["Deterministic Process Exit Code (0, 1, 2)"]
    end

    CLI & FS & USB --> STAGE
    YARAC --> YARA
    STAGE --> YARA & CLAM
    YARA & CLAM --> SYNTH
    SYNTH --> RECEIPT
    SYNTH --> EXIT
```

---

## Visual Walkthrough & CLI Execution Previews

### 1. Dual-Engine Threat Scanner (`scripts/twu_scan.py`)
Executes parallel inspection using compiled YARA AST bytecode rules and ClamAV signatures, persisting atomic forensic JSON receipts with full SHA-256 lineage.

![Dual Engine Scanner Preview](assets/yara_dual_scan.svg)

```text
======================================================================
  🛡️  TWU YARA & CLAMAV OFFLINE THREAT DEFENSE SCANNER
======================================================================
Target Path:       /tmp/quarantine_staging/test_payload.bin
SHA-256 Digest:    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
YARA Match Engine: [PASS] 0 rule violations (Ahead-of-Time AST bytecode)
ClamAV Subsystem:  [PASS] Clean signature match
Verdict Synthesis: CLEAN (Exit 0)
Receipt Persisted: data/receipts/scan_20261121_181100_e3b0c442.json
======================================================================
```
* **Command:** `python3 scripts/twu_scan.py scan /path/to/target --json`
* **Receipt Output:** `data/receipts/scan_<timestamp>_<hash>.json`

---

### 2. Ruleset Integrity Linter & AST Compiler (`scripts/twu_yara_vet.py`)
Validates upstream vendor rule manifests against strict SHA-256 digests, checks AST module allowlists, and compiles `index.yar` bytecode ahead of time.

![Ruleset Linter Preview](assets/yara_vet_compiler.svg)

```text
======================================================================
  ⚖️  YARA RULESET CRYPTOGRAPHIC & AST INTEGRITY VERIFIER
======================================================================
Manifest Verification: data/yara_rules/MANIFEST.json (48 rulesets verified)
Cryptographic Hashes:  All SHA-256 digests match upstream vendor signatures
AST Allowlist Policy:  0 prohibited modules, 0 unsafe external imports
Ahead-of-Time (AOT):   data/yara_rules/index.yar compiled cleanly via yarac
Integrity Status:      VERIFIED SECURE
======================================================================
```
* **Command:** `python3 scripts/twu_yara_vet.py verify`
* **Ruleset Inventory:** `data/yara_rules/README.md`

---

## Requirements

* **Python Runtime:** Python 3.10, 3.11, 3.12, or 3.13.
* **Native Security Binaries (Optional for basic AST parsing, recommended for live scanning):**
  * `yara` and `yarac`: For live rule matching and AOT compilation.
  * `clamscan` and `freshclam`: For ClamAV virus signature matching.

On Debian / Ubuntu:
```sh
sudo apt-get update && sudo apt-get install -y yara clamav clamav-freshclam
```

On Fedora / RHEL:
```sh
sudo dnf install -y yara clamav clamav-update
```

---

## Quick Start & Usage

From the repository root:

```sh
# 1. Check scanner engine availability and database freshness
python3 scripts/twu_scan.py status

# 2. Verify all cryptographic hashes and compile YARA rules ahead-of-time
python3 scripts/twu_yara_vet.py verify

# 3. Scan a target file or directory with structured JSON output
python3 scripts/twu_scan.py scan /path/to/target --json

# 4. Monitor directories with event debouncing
python3 scripts/twu_scan_event.py watch /path/to/incoming
```

---

## Test Suite & Verification

The repository includes a comprehensive 58-test suite exercising dual-engine verdicts, sandbox symlink containment, timeout handling, and AST linting:

```sh
python3 -m unittest scripts/test_twu_scan.py scripts/test_twu_yara_vet.py scripts/test_twu_scan_event.py
```

---

## Engineering Standards & Magi Bible

This project strictly adheres to the **[Magi Bible: Engineering Foundations & Safety Standards for AI Coding](MAGI_BIBLE.md)** and **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md)**:
* **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md)**: Universal contributor & AI agent onboarding guide, visual walkthrough requirements, zero-PII validation rules.
* **[MAGI_BIBLE.md](MAGI_BIBLE.md)**: Core engineering foundations, multi-seat governance, and verification checklists.
* **Rule 16 Comment Density ($\ge 25\%$):** Every module contains comprehensive structural headers and educational comments explaining rationale, side effects, and fail-closed invariants.
* **Fail-Closed Security Design:** Missing engines or unreadable files report `COULD-NOT-SCAN` with non-zero exit codes rather than falsely reporting clean status.
* **Deterministic Verification:** Zero reliance on unpinned external network dependencies during offline evaluation.

---

## License & Attribution

Project source code is distributed under the [MIT License](LICENSE).  
Vendored YARA rules retain their respective upstream licenses and attribution requirements; see the [rule inventory](data/yara_rules/README.md) and vendor subdirectories for upstream terms.
