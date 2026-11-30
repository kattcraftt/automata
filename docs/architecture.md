# Architecture

Technical architecture of the **automata** firmware analysis engine (v0.2.x).

---

## Table of Contents

- [Overview](#overview)
- [Design Principles](#design-principles)
- [System Layers](#system-layers)
- [Engine Layout](#engine-layout)
- [Analysis Pipeline](#analysis-pipeline)
- [Detection and Validation](#detection-and-validation)
- [Extraction](#extraction)
- [Extracted-Tree Scanning](#extracted-tree-scanning)
- [Binary Review](#binary-review)
- [Secrets, SBOM and CVE Correlation](#secrets-sbom-and-cve-correlation)
- [Image Header Verification](#image-header-verification)
- [Reporting](#reporting)
- [Memory and Safety Model](#memory-and-safety-model)
- [Build System and CI](#build-system-and-ci)
- [Extension Points](#extension-points)

---

## Overview

automata takes a firmware file (a flash dump, a vendor update image, a disk image), finds the containers and filesystems inside it, unpacks them, and analyzes what comes out: hardening of the binaries, embedded secrets, software components and known vulnerabilities in those components.

The engine is a single C17 library plus a CLI. It works offline on a single file, and the only runtime dependencies beyond libc are zlib and liblzma; everything else (bzip2, zstd, lz4 codecs and the external filesystem tools) is optional.

The repository also contains scaffolds for a machine-learning layer (`ml/`) and a web platform (`platform/`). Neither is connected to the engine yet; the engine is the only part that is implemented.

---

## Design Principles

1. **Never trust the input.** Firmware is attacker-controlled. Every read of a binary buffer is bounds-checked, every size field is validated against the buffer before use, and every extraction is bounded.
2. **Validate before reporting.** A magic number alone is not a finding. Short or collision-prone signatures are checked against real header fields (CRCs, versions, size fields) before they are reported.
3. **Say how sure you are.** Findings carry a confidence; low-confidence signature hits are hidden from the default report, and vulnerability matches are version-range matches that say so.
4. **Bounded work.** Decompression, extraction depth, file counts and total bytes all have limits, and a hit limit is reported rather than silently ignored.
5. **Offline and reproducible.** No network access; results depend only on the input and the built-in tables. Directory walks are sorted so two scans of the same tree produce the same report.
6. **No shell.** External tools are started with `fork`/`execv` and fixed argument vectors, never through `system()` or `popen()`.

---

## System Layers

```
        +-------------------------------------------------+
        |  CLI  (engine/src/main.c)                       |
        |  scan / extract / info / test / version / help  |
        +-------------------------------------------------+
                              |
        +-------------------------------------------------+
        |  Engine library  (libautomata.so + CLI binary)  |
        |  detection · extraction · analysis · reporting  |
        +-------------------------------------------------+
              |                         |
   +--------------------+     +------------------------------+
   | Native libraries   |     | Optional external tools      |
   | zlib, liblzma,     |     | unsquashfs, fsck.cramfs,     |
   | libbz2*, libzstd*, |     | ubireader_extract_files      |
   | liblz4*            |     +------------------------------+
   +--------------------+
                                * compiled in when found

   Planned, not implemented:  ml/ (classifiers)   platform/ (API, workers, storage)
```

---

## Engine Layout

All engine code lives under `engine/`. Modules are small and communicate through plain C structs passed by the caller.

| Layer | Modules | Responsibility |
| ----- | ------- | -------------- |
| Foundation | `util`, `hash` | Bounds-checked integer readers, file mapping, `mkdirp`, no-shell process helpers; SHA-256 and FNV-1a |
| Signal analysis | `entropy`, `strings` | Shannon entropy and sliding-window map, printable string extraction and counting |
| Detection | `identify`, `fwhdr` | Signature scanning with header validators; vendor image header parsing and checksum verification |
| Extraction | `extract`, `squashfs`, `fsextract` | Stream decompression, SquashFS/CramFS/JFFS2/UBI unpacking, `extract_all` orchestration |
| Analysis | `elf`, `secrets`, `sbom`, `cve` | ELF parsing and binary review, secret patterns, component detection, version-range CVE matching |
| Orchestration | `tree` | Walks extracted files, runs the analyzers per file, unpacks nested archives |
| Output | `report` | Human-readable and JSON reports |
| Entry points | `main`, `test` | CLI and the built-in self-test suite |

Dependency direction is downward: `main` calls `report`, `tree`, `extract` and the analyzers; the analyzers rely only on `util`/`hash`; `identify` calls `elf`, `squashfs` and `fsextract` only for header validation.

`engine/asm/entropy_x86_64.S` is assembled on x86-64 hosts (`HAVE_ASM` is defined) and exports `mem_diff_count_asm`, but no C code calls it yet; entropy and hashing are plain C.

---

## Analysis Pipeline

`automata scan <file> [-e|-r]` runs these stages in order (see `cmd_scan` in `main.c`):

```
 map file
    |
    +--> SHA-256 of the whole file
    +--> overall Shannon entropy
    +--> sliding-window entropy map (64 windows) --> sparkline
    +--> identify_scan -----------------> signature findings (validated, confidence-rated)
    |
    +--> [-e/-r] extract_all ----------> extracted regions on disk
    |
    +--> raw image: ELF headers, secrets, string count, SBOM strings
    |
    +--> [-e/-r] tree_scan over every extraction
    |        per regular file: ELF parse + binary review, secrets, SBOM (+ opkg status)
    |        [-r] nested containers unpacked and walked (depth, size and byte limits)
    |
    +--> cve_check over all components
    +--> fwhdr_analyze (CHK / TRX / uImage headers, checksums)
    |
    +--> report_human or report_json (-j)
```

Result arrays are heap-allocated in `cmd_scan` (up to 4096 ELFs, 4096 secrets, 1024 components, 4096 CVE entries, 4096 signature findings, 256 extractions). Scanner functions never report a count larger than the array they were given.

Without `-e`/`-r` only the raw image is analyzed: most firmware keeps its interesting content inside a compressed filesystem, so a plain scan sees little beyond signatures, entropy, image headers and kernel strings.

`extract <file> [-r]` runs detection and extraction only; `info <file>` prints basic file information (size, SHA-256, entropy and the number of signature findings).

---

## Detection and Validation

`identify.c` holds one table of 23 signatures. Each entry has a magic byte pattern, a label, a stable `sig_type_t` enum value and an optional validator:

```c
typedef float (*sig_validate_fn)(const uint8_t *p, size_t remaining);
```

The scan builds a 256-entry first-byte index so every input byte costs one table lookup. When a pattern matches, the validator inspects the real header and returns a confidence in (0, 1] or 0 to reject the hit. Entries without a validator get a confidence from the pattern length (4+ bytes: 1.0, 3: 0.7, 2: 0.5).

Examples of what validators check: GZIP (method, reserved flag bits, XFL, OS), XZ (stream flags), SquashFS v4 (version, block size and log, compression id, `bytes_used` within the buffer), JFFS2 (node type, length and header CRC), LZMA (properties byte, dictionary size, size field, first range-coder byte), CramFS (signature string), DTB (version, size and offsets), U-Boot (header CRC), UBI (erase-counter header CRC), PE (`PE\0\0` at `e_lfanew`), ELF (class, endianness, version, type, machine, program header size).

Consequences used elsewhere:

- `IDENTIFY_MIN_CONFIDENCE` (0.5) separates findings used for extraction and the default report from noise.
- `finding_t.length` records the size of a validated SquashFS or CramFS, and for UBI and JFFS2 the rest of the data, so findings inside them (for example the dozens of XZ blocks inside a SquashFS) are folded in the report.
- `identify_header()` checks only offset 0 of a file; the tree scanner uses it to decide whether a file is itself a container.

---

## Extraction

`extract_all()` takes the validated findings (confidence at least 0.5) in offset order and dispatches by `sig_type_t`:

| Type | Method |
| ---- | ------ |
| GZIP, XZ, LZMA | zlib / liblzma, output written as `0x<offset>_<type>.bin` |
| Bzip2, Zstandard, LZ4 | libbz2 / libzstd / liblz4 when compiled in (CMake detects them) |
| SquashFS | `unsquashfs` through `fork`/`execv`; the image is copied to a private temp file first |
| CramFS | `fsck.cramfs --extract` (or `cramfsck`) on a temp copy sized from the header |
| JFFS2 | native reader in `fsextract.c` |
| UBI | `ubireader_extract_files` on a temp copy from the UBI header to the end of the data |

Common rules:

- **Skip regions already unpacked.** After a successful extraction the covered range (`compressed` bytes, or the SquashFS `bytes_used`) is skipped, so a SquashFS is not re-extracted as dozens of XZ streams. JFFS2 and UBI cover the rest of the data they consumed.
- **Decompression is bounded** to 256 MB per stream. Truncated streams are handled (no infinite loops) and empty outputs are deleted.
- **Missing tools or codecs** make that extraction fail quietly; the container stays unpacked.
- **External tools never see a shell.** `util_find_in_path()` resolves the program (the sbin directories are searched in addition to `PATH`), and `util_run()` starts it with stdout/stderr silenced.

### JFFS2 reader

JFFS2 is a log of nodes, so it is parsed natively: every node must have a valid header CRC (a raw CRC32 with init 0 and no final inversion), directory entries and data nodes are checked with their own CRCs, the newest directory entry per (parent, name) wins, and data nodes are applied oldest to newest. Supported compression: none, zero, rtime and zlib (a zlib header without an end-of-stream marker, inflated raw exactly as the kernel does). LZO, LZMA and dynrubin nodes are skipped.

Hostile images are handled structurally: entry names containing `/`, `.` or `..` are dropped, a child is only placed under a real directory entry (never under a symlink), and files are opened with `O_NOFOLLOW`.

---

## Extracted-Tree Scanning

`tree_scan(label_base, path, limits, results)` walks an extracted file or directory and appends to caller-owned arrays, so one result structure can accumulate over several extractions.

- Directory entries are read with `scandir` and sorted, so output order is reproducible.
- Only regular files are read (`lstat`); symlinks, devices, FIFOs and sockets are skipped and never followed.
- Per file it runs ELF parsing plus binary review, secret scanning (flags: binary files skip keyword patterns, web UI files and UI string tables skip them too) and SBOM scanning. A file named `.../opkg/status` is parsed as an OpenWrt package database.
- Components are de-duplicated by name and version, and the first file where each was seen is kept as its location.
- With `recursive` set, a file that itself starts with a container signature (gzip, xz, lzma, bzip2, zstd, lz4, SquashFS, CramFS, JFFS2, UBI) is unpacked into `<file>.nested/` and walked at depth + 1. A container whose contents were scanned is not also scanned in its raw, compressed form.
- Limits (`tree_limits_t`): nesting depth 4, 64 MiB per file, 200,000 files, 4 GiB total scanned plus decompressed bytes. If any limit or a result array is hit, `truncated` is set and the report says results are incomplete.
- All result paths are labels relative to the extraction directory, never absolute host paths.

---

## Binary Review

`elf_review()` rates an executable from what it imports, without disassembling it.

1. `PT_DYNAMIC` gives `DT_STRTAB`/`DT_STRSZ`, which are mapped to a file offset through the `PT_LOAD` segments, so the dynamic string table is found even when section headers are stripped.
2. Names in that table are matched against capability lists: execution (`exec*`, `posix_spawn`), shell strings (`system`, `popen`), listening (`bind`, `listen`, `accept`), stdio redirection (`dup2`, `dup3`), unsafe string functions, and so on. The binary is also searched for `/bin/sh`-style strings.
3. Rating rules:
   - **HIGH:** accepts connections, redirects stdio and executes programs, in a binary under 100 KiB with fewer than 48 dynamic symbols that is not a known remote-access service (a bind-shell shape).
   - **MEDIUM:** network services that call `system()`/`popen()`, can start a shell, or are known remote-access services (dropbear, telnetd, ftpd, ...).
   - **LOW:** network services using unbounded string functions, or any `system()`/`popen()` use.
4. BusyBox (a multi-call binary), shared libraries, kernel modules and well-known network clients (wget, curl, ssh, ...) are not rated.

The result is a triage list, not a verdict: capability is inferred from imports and strings, not from call sites.

---

## Secrets, SBOM and CVE Correlation

**Secrets** (`secrets.c`) are table-driven. Each of the 17 patterns carries a type, a confidence and flags: case-insensitive matching, "text only" (keyword patterns are ignored in compiled binaries and web UI files), "value check" (a literal value must follow: not `$var`, `%s`, member access such as `cf.pwd.value`, a function call or multi-word UI text), and "PEM body" (a base64 body must follow the `BEGIN` line). AWS key IDs are checked for word boundaries and character set. Password values that are the MD5 of a well-known default password are reported as default credentials.

**SBOM** (`sbom.c`) has two sources. String patterns find version strings for 15 component families in any file. `sbom_parse_opkg_status()` reads the OpenWrt package database and maps package names to the names the CVE table uses (`kernel` to `linux-kernel`, `libopenssl` to `openssl`, ...), dropping the package release suffix (`2.1-1` becomes `2.1`).

**CVE correlation** (`cve.c`) is an offline lookup. Each row has a component, an optional `introduced_version`, an upper bound (`affected_version`), a `fixed_version`, a severity and an optional `condition` (an applet, feature or configuration the bug needs). Kernels, OpenSSL and nginx have one row per stable branch because fixes are backported per branch. `version_compare()` handles dotted versions with trailing letters (`1.0.1g`, `9.7p1`). The table holds 68 CVEs in 101 rows. A match means "this version is in the vulnerable range"; vendor patches and build options are not considered.

---

## Image Header Verification

`fwhdr_analyze()` finds and verifies vendor container headers:

- **Netgear CHK** (`*#$^`): board id, version bytes, and two checksums (header, with its own field zeroed, and payload) using Netgear's Fletcher-style sum.
- **Broadcom TRX** (`HDR0`, v1 and v2): length, CRC32 (raw CRC, init `0xFFFFFFFF`, no final inversion, over everything after the CRC field) and the kernel/rootfs partition offsets.
- **U-Boot uImage:** header CRC and data CRC, image name, architecture, OS, type and compression. Headers whose own CRC is wrong are not reported.

Each header carries an `integrity` result: verified, mismatch (including a truncated payload) or not checked. This is how a corrupt flash dump or download is distinguished from a clean image.

---

## Reporting

`report.c` produces two outputs from one `analysis_result_t`:

- **Human report** (default): header block, image headers, signature findings (low-confidence hits hidden, container internals folded, long runs of the same type grouped), extractions, ELF summary and per-file lines, binary review, secrets (public certificates listed separately), then the entropy sparkline, SBOM and CVE matches printed by `main`. `-v` shows everything.
- **JSON** (`-j`): one JSON object with the file metadata, image headers, signatures, extractions, ELFs, secrets, components and CVEs.

Untrusted strings (paths from the firmware) are escaped with `report_print_safe()` for the terminal and `report_json_string()` for JSON. One known gap: the `description` of a secret is printed into JSON without escaping, so a description containing a double quote (the default-password-hash finding) produces invalid JSON.

---

## Memory and Safety Model

- All binary parsing goes through the bounds-checked readers in `util.h` or explicit size checks; out-of-bounds reads return 0 instead of faulting.
- The input file is memory-mapped read-only; scanners work on that mapping without copying.
- Hot scanning loops allocate nothing. Dynamic allocation is used for result arrays, the entropy map, directory listings and JFFS2 node tables, each with a matching free.
- Every decompression has an output cap; every extraction records and respects the range it consumed.
- The engine has been run under AddressSanitizer and UBSan on the test suite and on real firmware images; see [contributing.md](contributing.md) for how to do the same.

---

## Build System and CI

- CMake 3.16+. `engine/CMakeLists.txt` builds one source list into both `libautomata.so` and the `automata` executable, with `-Wall -Wextra -O2` and the stack protector.
- `engine/asm/entropy_x86_64.S` is added to the sources on x86-64 hosts and carries a `.note.GNU-stack` section so the binary does not get an executable stack.
- Optional codecs are detected at configure time (`find_package(BZip2)`, `find_library` for zstd and lz4) and compiled in with `HAVE_BZIP2`, `HAVE_ZSTD`, `HAVE_LZ4`.
- `enable_testing()` registers `engine_tests`, which runs `automata test`.
- GitHub Actions (`.github/workflows/ci.yml`) installs the build dependencies, builds, and runs `ctest --test-dir build --output-on-failure`.

---

## Extension Points

| To add | Where | See |
| ------ | ----- | --- |
| A file format | `identify.c` signature table (and a validator) | [contributing.md](contributing.md#adding-signatures) |
| A filesystem or codec | `extract.c` / `fsextract.c` and the `extract_all` switch | [contributing.md](contributing.md#adding-an-extractor) |
| A vendor image header | `fwhdr.c` | [contributing.md](contributing.md#adding-image-header-parsers) |
| A secret pattern | `secrets.c` table | [contributing.md](contributing.md#adding-secret-patterns) |
| A component or CVE | `sbom.c` / `cve.c` tables | [contributing.md](contributing.md#adding-cve-entries) |
| A new analyzer | new module, called from `tree.c` or `main.c` | [contributing.md](contributing.md#adding-a-new-module-step-by-step) |

Planned layers (see the [roadmap](roadmap.md)): a Python bridge over `libautomata.so`, machine-learning classifiers in `ml/`, and a web platform in `platform/`. The intended boundary between the engine and those layers is structured data (JSON), not shared memory.
