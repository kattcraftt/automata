# Automata Firmware Analysis Engine - Roadmap

A comprehensive development roadmap organized by phases. This serves as the project's north star — tracking delivered milestones, current development priorities, and long-term architectural objectives.

---

## Vision

`automata` aims to be a complete, self-contained firmware security analysis platform: combining a native C17 engine for raw speed and zero-dependency binary triage, machine learning classifiers for intelligent detection of obfuscated code and unknown components, and a modern web platform for team collaboration and compliance reporting.

---

## Phase 1: Engine Core (IN PROGRESS — v0.2.x) 🚧

Status: the core analysis pipeline works end to end on real firmware (Netgear R7000, OpenWrt-based IoTGoat, a Tenda router flash dump). The items below the line are follow-ups to the delivered pipeline.

- [x] Shannon entropy analysis
- [x] Magic signature scanning (23 builtin signatures, header-validated so noise is not reported)
- [x] GZIP + LZMA/XZ extraction
- [x] ELF binary security assessment (NX, PIE, RELRO; reported per file kind, `DT_BIND_NOW` for full RELRO)
- [x] Hardcoded secret detection (17 patterns, table-driven, with false-positive validation)
- [x] String extraction
- [x] SHA-256 + FNV-1a hashing
- [x] JSON + human-readable reports
- [x] Unit tests (37/37 passing, including real filesystem images)
- [x] Expanded signature database (6 → 23 patterns)
- [x] Expanded secrets scanner (2 → 17 patterns, table-driven)
- [x] Entropy visualization data (sliding window + sparkline)
- [x] SBOM generation (15 component families, plus the OpenWrt package database)
- [x] CVE correlation (68 CVEs in 101 per-branch version rows, with introduced/fixed ranges and `requires:` conditions)
- [x] SquashFS extraction (via unsquashfs)
- [x] CLI subcommand architecture (scan/test/extract/info/version/help)
- [x] Recursive extraction — extract filesystems, then scan contents (`-r`; depth, size and byte limits)
- [x] JFFS2 (native reader), CramFS and UBI/UBIFS filesystem extraction
- [x] Bzip2/Zstandard/LZ4 extraction support (optional libraries)
- [x] Image header verification — Netgear CHK, Broadcom TRX and U-Boot uImage with checksum checks and partition offsets
- [x] Binary review — import-based rating of bind-shell shapes and network services that run shell commands
- [x] Hardened extraction — no shell for external tools, symlinks never followed, JFFS2 path-traversal protection, decompression and tree-scan limits
- [x] GitHub Actions CI (build and `ctest` on push and pull request)

Open follow-ups for Phase 1:

- [ ] Report files: write complete text and JSON reports to disk, not just the terminal
- [ ] Stable JSON schema, with all strings escaped (currently a description containing a double quote makes `-j` output invalid)
- [ ] Report why a detected container could not be unpacked (missing tool, unsupported compression) instead of skipping it silently
- [ ] Credential classification (hash vs plaintext vs placeholder vs default), severity separate from confidence, and de-duplication of identical values across files
- [ ] Vulnerability data as a versioned data file with vendor/product identity, instead of a C table

---

## Phase 2: Advanced Analysis (v0.3.x)

Focus: Deep static binary inspection, attack surface mapping, and heuristic vulnerability detection.

- [ ] **Binary hardening audit** — *partial:* NX, PIE and RELRO (partial/full) are reported per file kind. Still open: stack canaries, FORTIFY_SOURCE, ASLR-related checks, RPATH/RUNPATH issues
- [ ] **Crypto detection** — find hardcoded crypto constants (AES S-boxes, DES permutation tables, RSA key material)
- [ ] **Command injection vectors** — *partial:* executables that import `system()`/`popen()`/`exec*` and listen on the network are flagged from their imports. Still open: call-site analysis in disassembled code
- [ ] **Filesystem analysis** — *partial:* extracted SquashFS/CramFS/JFFS2/UBIFS trees are scanned file by file. Still open: file permissions, SUID binaries, world-writable files
- [ ] **Network service detection** — *partial:* binaries that listen for connections are identified from their imports. Still open: listening ports and services from config files
- [ ] **Bootloader analysis** — U-Boot environment parsing, boot command chain analysis (U-Boot image headers are already parsed)
- [ ] **Custom signature rules** — YARA-like rule engine for user-defined patterns
- [ ] **Plugin system** — loadable `.so` modules for custom analyzers

---

## Phase 3: ML Integration (v0.4.x)

Focus: Machine-learning models for entropy classification, firmware anomaly detection, and automated component profiling.

- [ ] **Training data pipeline** — generate labeled dataset from known firmware samples
- [ ] **Vulnerability classifier** — scikit-learn model to classify firmware risk level
- [ ] **Anomaly detection** — entropy-based anomaly detection for obfuscated/encrypted regions
- [ ] **Component identification** — ML-based identification of SDK versions, chipset families
- [ ] **Python bridge** — ctypes/cffi binding from Python to `libautomata.so`

---

## Phase 4: Platform (v1.0.x)

Focus: Scalable backend, distributed workers, multi-tenant database, and web dashboard.

- [ ] **FastAPI backend** — REST API for firmware upload/analysis
- [ ] **PostgreSQL storage** — analysis results, firmware metadata, user data
- [ ] **Redis + Celery** — async analysis job queue
- [ ] **Docker deployment** — docker-compose for full stack
- [ ] **Web dashboard** — React/Vue frontend for results visualization
- [ ] **Team features** — multi-user, projects, sharing, notifications
- [ ] **CI/CD pipeline** — *partial:* build and test run on GitHub Actions. Still open: release automation and packaging

---

## Research Areas

Continuous exploration topics to integrate into future versions:

- **Firmware emulation** — QEMU-based dynamic analysis and full-system emulation
- **Symbolic execution** — automated vulnerability discovery in parsed binary routines
- **Taint analysis** — tracking untrusted input from network interfaces to internal memory
- **IoT protocol analysis** — MQTT, CoAP, Zigbee, and proprietary radio protocol fuzzing
- **Supply chain analysis** — component provenance and software pedigree tracking
- **Ecosystem benchmarking** — comparative evaluations against binwalk, EMBA, FirmWalker, and FAT
