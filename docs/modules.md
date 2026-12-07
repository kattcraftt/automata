# Module Reference

Reference documentation for each module of the **automata** engine (v0.2.x). Headers live in `engine/include/automata/`, sources in `engine/src/`. Include `automata/automata.h` to get everything.

---

## Table of Contents

1. [util](#util)
2. [hash](#hash)
3. [entropy](#entropy)
4. [strings](#strings)
5. [identify](#identify)
6. [fwhdr](#fwhdr)
7. [extract](#extract)
8. [squashfs](#squashfs)
9. [fsextract](#fsextract)
10. [elf](#elf)
11. [tree](#tree)
12. [secrets](#secrets)
13. [sbom](#sbom)
14. [cve](#cve)
15. [report](#report)
16. [main (CLI)](#main-cli)
17. [test](#test)

Conventions used throughout: functions return `0` on success and `-1` on error unless noted; every function that fills a caller-provided array takes the array size and never reports a count larger than that size; integer readers return `0` when the read would be out of bounds.

---

## util

### Purpose
Bounds-checked integer readers, file mapping, directory creation and helpers for starting external programs without a shell.

### Header
`engine/include/automata/util.h`

### Functions
- `read_u16_le()`, `read_u16_be()`, `read_u32_le()`, `read_u32_be()`, `read_u64_le()`, `read_u64_be()` take `(data, size, offset)` and return `0` if `offset + width` exceeds `size`.
- `safe_strncpy(dst, src, n)` copies and always NUL-terminates.
- `map_file(path, &mf)` / `unmap_file(&mf)` memory-map a file read-only into a `mapped_file_t` (`data`, `size`).
- `mkdirp(path)` creates a directory and its parents (any path length) and returns `-1` if the directory cannot be created or something else is in the way.
- `util_find_in_path(prog, out, out_size)` finds an executable in `PATH` plus the sbin directories; returns 1 if found.
- `util_run(exe, argv)` runs a program with `fork`/`execv`, stdout and stderr silenced, and returns its exit status (or `-1`).
- `util_write_temp(data, len, path_out, path_size)` writes data to a private temporary file.

---

## hash

### Purpose
SHA-256 (FIPS 180-4) and 32-bit FNV-1a.

### Header
`engine/include/automata/hash.h`

### Functions
- `sha256_hash(data, size, uint8_t out[32])` writes the binary digest.
- `hash_fnv1a(data, size)` returns a 32-bit FNV-1a hash (offset basis `2166136261` for empty input).
- `mem_diff_count(a, b, n)` counts differing bytes (plain C).

---

## entropy

### Purpose
Shannon entropy in bits per byte (0.0 to 8.0), for the whole file and as a sliding-window map used for the sparkline.

### Header
`engine/include/automata/entropy.h`

### Functions
- `entropy_calculate(data, size)` returns the entropy of a buffer.
- `entropy_byte_histogram(data, size, size_t counts[256])` fills a 256-bin histogram.
- `entropy_sliding_map(data, size, window, step, &map)` allocates an `entropy_map_t` (`values`, `count`); free it with `entropy_map_free()`. `scan` uses a window of one 64th of the file, which gives the 64-mark sparkline.

`engine/asm/entropy_x86_64.S` exports `mem_diff_count_asm` on x86-64 hosts; it is assembled into the build but the C code does not call it yet.

---

## strings

### Purpose
Printable ASCII string extraction.

### Header
`engine/include/automata/strings.h`

### Functions
- `string_extract(data, size, min_len, out, max, &count)` fills an array of `extracted_string_t` (offset, text) for runs of at least `min_len` printable bytes.
- `string_count(data, size, min_len)` counts such runs without storing them and without any cap; this is what `scan` reports as `Strings:`.

---

## identify

### Purpose
Signature scanning with header validation.

### Header
`engine/include/automata/identify.h`

### Types
```c
typedef float (*sig_validate_fn)(const uint8_t *p, size_t remaining);

typedef struct {
    const uint8_t *pattern;
    size_t pattern_len;
    const char *label;
    sig_type_t type;            /* SIG_ELF, SIG_GZIP, SIG_SQUASHFS_LE, ... */
    sig_validate_fn validate;   /* NULL = confidence from pattern length */
} signature_t;

typedef struct {
    size_t offset;
    const char *label;
    float confidence;
    sig_type_t type;
    size_t length;              /* validated SquashFS/CramFS size; remaining bytes for UBI/JFFS2; else 0 */
} finding_t;
```

### Functions
- `identify_scan(data, size, out_findings, max, &count)` returns every validated match in offset order. Matches the validator rejects are not reported.
- `identify_header(data, size, &finding)` checks only offset 0 and returns 1 for a signature with confidence at least `IDENTIFY_MIN_CONFIDENCE`.

### Signature table (23 entries)

| Label | Magic | Validator checks | Default confidence if rejected-free |
| ----- | ----- | ---------------- | ----------------------------------- |
| ELF Binary | `\x7fELF` | class, endianness, version, type, machine, program header size | by validator |
| ZIP Archive | `PK\x03\x04` | none | 1.0 |
| GZIP Archive | `\x1f\x8b` | method 8, reserved flag bits, XFL, OS | 0.9 |
| XZ Archive | `\xfd7zXZ\x00` | stream flags and check type | 1.0 |
| SquashFS (BE) / (LE) | `sqsh` / `hsqs` | v4 superblock: version, compression id, block size and log, `bytes_used` within the data; otherwise 0.3 | 1.0 |
| SquashFS (LZMA) | `qlzs` | none (vendor variant) | 0.3 |
| JFFS2 (LE) / (BE) | `\x85\x19` / `\x19\x85` | node type, length, header CRC (CRC mismatch scores 0.4) | 1.0 |
| U-Boot Image | `\x27\x05\x19\x56` | header CRC (mismatch scores 0.4) | 1.0 |
| LZMA | `\x5d\x00\x00` | dictionary size, size field, first range-coder byte 0 | 0.9 |
| Bzip2 | `BZh` | level digit and block signature | 1.0 |
| CramFS | `\x45\x3d\xcd\x28` | `Compressed ROMFS` at offset 16 | 1.0 |
| UBIFS | `\x31\x18\x10\x06` | none | 1.0 |
| Android Boot | `ANDROID!` | none | 1.0 |
| PEM Certificate | `-----BEGIN` | none | 1.0 |
| Device Tree Blob | `\xd0\x0d\xfe\xed` | total size, version, offsets | 1.0 |
| cpio (newc) | `070701` | 104 hex digits in the header | 1.0 |
| PE/COFF | `MZ` | `PE\0\0` at `e_lfanew` | 1.0 |
| 7-Zip | `7z\xbc\xaf\x27\x1c` | none | 1.0 |
| Zstandard | `\x28\xb5\x2f\xfd` | frame descriptor reserved bit | 0.9 |
| LZ4 Frame | `\x04\x22\x4d\x18` | FLG version and reserved bit | 0.9 |
| UBI image | `UBI#` | erase-counter header version, offsets, header CRC (mismatch scores 0.3) | 1.0 |

Findings with confidence below `IDENTIFY_MIN_CONFIDENCE` (0.5) are ignored by extraction and hidden from the default report.

---

## fwhdr

### Purpose
Parses vendor container headers and verifies their checksums.

### Header
`engine/include/automata/fwhdr.h`

### Types
`fwhdr_t` holds the header `offset`, `format` (`NETGEAR CHK`, `TRX v1`, `TRX v2`, `uImage`), a human-readable `summary`, the covered payload `length`, `integrity` (`1` all checks passed, `0` mismatch or truncated payload, `-1` not checked), a `checks` string (for example `header checksum OK, image checksum OK`) and up to four named partitions (`part_name`, `part_offset`, `part_length`, absolute offsets in the file).

### Functions
- `fwhdr_analyze(data, size, out, max, &count)` finds and verifies all headers.
- `fwhdr_netgear_checksum(data, size)` computes Netgear's checksum: sums `c0` of the bytes and `c1` of the running `c0`, both folded to 16 bits, returned as `(c1 << 16) | c0`.

### Formats
- **Netgear CHK** (`*#$^`): header length, board id, version bytes (decoded as `a.b.c.d_e.f.g`), kernel and rootfs lengths. The header checksum is computed with its own field zeroed; the image checksum covers the payload after the header.
- **Broadcom TRX** (`HDR0`): length, CRC32 (raw CRC with init `0xFFFFFFFF` and no final inversion, over everything after the CRC field), flags, version 1 or 2, and partition offsets (kernel, rootfs, ...).
- **U-Boot uImage:** header CRC, data CRC, image name, architecture, OS, type and compression. A header whose own CRC does not match is not reported.

A truncated payload is reported as an integrity problem rather than a crash. The checksum rules were verified against a real Netgear R7000 image and are covered by a known-answer test.

---

## extract

### Purpose
Stream decompression and the `extract_all()` orchestration.

### Header
`engine/include/automata/extract.h`

### Types
```c
typedef struct {
    char path[512];             /* output file or directory */
    char type[64];              /* "gzip", "lzma", "bzip2", "zstd", "lz4", "squashfs", "cramfs", "jffs2", "ubi" */
    size_t offset;              /* where it was found in the input */
    size_t compressed;          /* bytes of input consumed (SquashFS: bytes_used) */
    size_t decompressed;        /* bytes written for streams; 0 for filesystems */
} extract_result_t;
```

### Functions
- `extract_gzip()`, `extract_lzma()` (raw LZMA and XZ), `extract_bzip2()`, `extract_zstd()`, `extract_lz4()` decompress one stream starting at an offset into `<out_dir>/0x<offset>_<type>.bin`. Output is capped at 256 MB; truncated streams stop cleanly; empty results are deleted.
- `extract_have_bzip2()`, `extract_have_zstd()`, `extract_have_lz4()` report whether the optional codec was compiled in (the `extract_*` function returns `-1` otherwise).
- `extract_all(data, size, out_dir, out_results, max, &count)` extracts every validated finding (confidence at least 0.5), dispatching by `sig_type_t` to the stream codecs, `squashfs_extract()`, `cramfs_extract()`, `jffs2_extract()` and `ubi_extract()`. After a successful extraction the consumed range is skipped. Failures are not reported in the results.

---

## squashfs

### Purpose
SquashFS v4 superblock validation and extraction through `unsquashfs`.

### Header
`engine/include/automata/squashfs.h`

### Functions
- `squashfs_superblock_size(data, size, offset)` returns `bytes_used` if the superblock is a plausible v4 image (version 4, compression id 1 to 6, block size a power of two between 4 KiB and 1 MiB matching the block log, `bytes_used` between the superblock size and the remaining data), else `0`.
- `squashfs_extract(data, size, offset, out_dir)` copies the image to a private temp file and runs `unsquashfs -f -d out_dir` with `fork`/`execv`. When `unsquashfs` exits non-zero (for example because device nodes cannot be created without root) a populated output directory is still accepted.
- `squashfs_available()` returns 1 if `unsquashfs` is on the path.

---

## fsextract

### Purpose
Extraction of JFFS2, CramFS and UBI/UBIFS.

### Header
`engine/include/automata/fsextract.h`

### Functions
- `jffs2_extract(data, size, offset, big_endian, out_dir, &span, &files, &unsupported)` is a native reader. It requires a valid header CRC for every node, checks directory entry and data CRCs, keeps the newest directory entry per (parent, name), applies data nodes oldest to newest, and supports none, zero, rtime and zlib compression. LZO, LZMA and dynrubin nodes are skipped and counted in `unsupported` (the affected files are zero-filled). Names containing `/`, `.` or `..` are dropped, children are only placed under real directory entries (never a symlink), files are opened with `O_NOFOLLOW`, and per-file and total sizes are capped. On success it sets `span` to the bytes covered by valid nodes and `files` to the number of files and symlinks written.
- `cramfs_size(data, size, offset)` returns the image size from a valid little-endian header (the `Compressed ROMFS` signature must be present), else `0`.
- `cramfs_extract()` runs `fsck.cramfs --extract=<dir>` (or `cramfsck`) on a temp copy; `cramfs_available()` checks for the tool.
- `ubi_extract()` runs `ubireader_extract_files -o <dir>` on a temp copy from the UBI header to the end of the data; `ubi_available()` checks for the tool.

---

## elf

### Purpose
ELF parsing, hardening checks and the import-based binary review.

### Header
`engine/include/automata/elf.h`

### Types
`elf_info_t` holds `ei_class`, `ei_data`, `e_type`, `e_machine`, the hardening flags (`has_nx`, `has_relro`, `has_bind_now`, `is_pie`, `is_stripped`, `has_gnu_stack`, `has_interp`), the `kind` (`ELF_KIND_RELOCATABLE`, `ELF_KIND_EXEC`, `ELF_KIND_PIE`, `ELF_KIND_SHARED`, `ELF_KIND_CORE`), the review result (`caps`, `risk` 0 to 3, `risk_note`) and `path` (empty for ELFs found in the raw image).

### Functions
- `elf_header_valid(data, size)` strictly checks class, endianness, version, type, machine and program header entry size, so stray `\x7fELF` byte sequences are not parsed.
- `elf_parse_buf(data, size, &info)` and `elf_parse_file(path, &info)` fill an `elf_info_t`.
- `elf_arch_string(e_machine)` names common architectures (ARM, AArch64, MIPS, x86, x86_64, PowerPC, RISC-V, ...) and returns `Unknown` otherwise.
- `elf_kind_string()`, `elf_pie_string()` (`yes`/`no`/`n/a`), `elf_nx_string()` (`yes`/`no`/`unknown`/`n/a`) and `elf_relro_string()` (`None`/`Partial`/`Full`/`n/a`) give the verdicts used in reports. They return `n/a` where a mitigation does not apply (relocatable objects such as kernel modules; PIE for shared objects) and NX is `unknown` when there is no `PT_GNU_STACK`.
- `elf_review(data, size, &info)` performs the binary review described below; `elf_risk_string(risk)` names the rating.

### Hardening checks
- **NX:** `PT_GNU_STACK` flags without the execute bit.
- **PIE:** `ET_DYN` with a `PT_INTERP` (shared objects are reported as `shared object`, not PIE).
- **RELRO:** `PT_GNU_RELRO` is partial; with `DT_BIND_NOW` (or `DF_BIND_NOW` / `DF_1_NOW`) it is full.
- **Stripped:** no `.symtab` section.

### Binary review
For executables (not shared objects, kernel modules or BusyBox) the dynamic string table is located through `PT_DYNAMIC` (`DT_STRTAB`, `DT_STRSZ`, mapped via `PT_LOAD`), and imported names set capability bits: `ELFCAP_EXEC`, `ELFCAP_SYSTEM`, `ELFCAP_LISTEN`, `ELFCAP_ACCEPT`, `ELFCAP_BIND`, `ELFCAP_DUP`, `ELFCAP_CONNECT`, `ELFCAP_UNSAFE`, `ELFCAP_SOCKET`, plus `ELFCAP_SHELLSTR` when the binary contains `/bin/sh`-style strings. Ratings:

- **HIGH (3):** listens and accepts, redirects stdio and executes programs, in a binary under 100 KiB with fewer than 48 dynamic symbols that is not a known remote-access service.
- **MEDIUM (2):** a network service that calls `system()`/`popen()`, can start a shell, or is a known remote-access service (dropbear, telnetd, utelnetd, sshd, ftp daemons).
- **LOW (1):** a network service using unbounded string functions, or any use of `system()`/`popen()`.

Known network clients (wget, curl, ftp, ssh, ...) are not rated. The rating is a capability triage from imports and strings; call sites are not analyzed.

---

## tree

### Purpose
Runs the per-file analyzers over an extracted tree and unpacks nested containers.

### Header
`engine/include/automata/tree.h`

### Types
- `tree_limits_t`: `analyze` (run the analyzers; 0 = unpack only), `recursive`, `max_depth` (default 4), `max_file_size` (64 MiB), `max_files` (200,000) and `max_total_bytes` (4 GiB scanned plus decompressed).
- `tree_results_t`: caller-owned arrays and counts for ELFs, secrets and components (appended to, so it can accumulate across calls), plus `files_scanned`, `files_skipped`, `nested_extractions`, `bytes_total` and `truncated`.

### Functions
- `tree_limits_default(&lim)` fills the defaults.
- `tree_scan(label_base, path, &lim, &results)` scans a file or directory. `label_base` is stripped from result paths so they are relative to the extraction directory.

### Behaviour
Entries are visited in sorted order; only regular files are read and symlinks are never followed. Secrets use `SECRETS_F_AUTODETECT`, plus `SECRETS_F_BINARY` for ELF files and `SECRETS_F_WEBUI` for web UI pages and string tables. A file named `.../opkg/status` feeds `sbom_parse_opkg_status()`. Components are de-duplicated by name and version. With `recursive`, a file starting with a container signature is unpacked into `<file>.nested/` and walked at the next depth, and its raw bytes are not analyzed again. If a limit or a result array is exhausted, `truncated` is set.

---

## secrets

### Purpose
Table-driven credential and key detection.

### Header
`engine/include/automata/secrets.h`

### Types
```c
typedef enum { PRIVATE_KEY, CERTIFICATE, PASSWORD, API_KEY, SSH_KEY, AWS_KEY, GENERIC_TOKEN, HARDCODED_CRED } secret_type_t;

typedef struct {
    size_t offset;              /* offset in the file (or in the raw image when source is empty) */
    secret_type_t type;
    char description[128];
    char context[256];          /* printable bytes around the match */
    float confidence;
    char source[256];           /* file inside an extracted tree; empty = raw image */
} secret_finding_t;
```

### Functions
- `secrets_scan(data, size, out, max, &count)` scans with default flags.
- `secrets_scan_ex(data, size, out, max, &count, flags)` adds flags: `SECRETS_F_BINARY` (compiled binary), `SECRETS_F_AUTODETECT` (binary if a NUL appears in the first 4 KB) and `SECRETS_F_WEBUI` (web UI page, script or string table). In binaries and web UI files the keyword patterns are skipped.
- `secret_type_string(type)` names a type.

### Pattern table (17 entries)

| Pattern | Type | Confidence | Validation |
| ------- | ---- | ---------- | ---------- |
| `-----BEGIN RSA PRIVATE KEY-----`, `... EC ...`, `... DSA ...`, `-----BEGIN PRIVATE KEY-----` | PRIVATE_KEY | 1.0 | a base64 body of at least 40 characters must follow |
| `-----BEGIN SSH` | SSH_KEY | 1.0 | base64 body required |
| `-----BEGIN CERTIFICATE-----` | CERTIFICATE | 0.9 | base64 body required |
| `ssh-rsa AAAA`, `ssh-ed25519 AAAA` | SSH_KEY | 0.9 | none |
| `AKIA` | AWS_KEY | 0.8 | 16 more characters from `A-Z2-7`, on word boundaries; skipped in binaries |
| `password=`, `passwd=` | PASSWORD | 0.6 | case-insensitive, literal value required; MD5 of a well-known default password is reported as a default credential (HARDCODED_CRED, 0.95) |
| `secret_key=`, `api_key=` | GENERIC_TOKEN / API_KEY | 0.7 | literal value required |
| `token=` | GENERIC_TOKEN | 0.5 | literal value required |
| `Authorization: Bearer ` | GENERIC_TOKEN | 0.7 | literal value required |
| `root:$` | HARDCODED_CRED | 0.9 | text files only |
| `admin:` | HARDCODED_CRED | 0.5 | text files only; `x`, `*`, `!` and empty fields (passwd/group entries) are ignored, a `$` hash scores 0.9 |

A "literal value" is a value of at least four characters that is not a variable or format reference (`$var`, `%s`), member access (`cf.pwd.value`), a function call, or quoted multi-word UI text.

---

## sbom

### Purpose
Component and version detection.

### Header
`engine/include/automata/sbom.h`

### Types
`component_t` has `name`, `version`, `source` (`string` or `opkg`) and `location` (the file inside an extracted tree where it was first seen; empty for the raw image).

### Functions
- `sbom_scan(data, size, out, max, &count)` finds version strings with 18 prefix patterns covering 15 families: `linux-kernel`, `busybox`, `openssl`, `dropbear`, `openssh`, `lighttpd`, `nginx`, `mini_httpd`, `dnsmasq`, `iptables`, `uclibc`, `musl`, `curl`, `mbedtls` and `miniupnpd`. Versions include release suffixes (`1.0.1g`, `9.3p2`); matches are de-duplicated and the count is clamped to `max`.
- `sbom_parse_opkg_status(data, size, out, max, &count)` parses an OpenWrt package database (`Package:` / `Version:` pairs). Package names are mapped to the CVE table names (`kernel` to `linux-kernel`, `libopenssl` to `openssl`, `libmbedtls` to `mbedtls`, ...) and the package release suffix is dropped (`4.9.152-1-abc` becomes `4.9.152`).

---

## cve

### Purpose
Offline vulnerability correlation by version range.

### Header
`engine/include/automata/cve.h`

### Types
`cve_entry_t`: `cve_id`, `component`, `introduced_version` (inclusive; empty = no lower bound), `affected_version` (`<X`: up to and including X), `fixed_version`, `severity`, `description` and `condition` (an applet, feature or configuration the bug needs).

### Functions
- `cve_check(components, n, out, max, &count)` returns the table entries whose component name matches and whose version is at or above `introduced_version`, at or below `affected_version` and below `fixed_version`. Duplicates (same CVE and component) are removed and the count is clamped to `max`. Versions are compared by `version_compare()`, which understands dotted numbers with trailing letters.

### Coverage
68 CVEs in 101 rows. Fixes backported per branch (kernel, OpenSSL, nginx) use one row per stable branch.

| Component | CVEs |
| --------- | ---- |
| openssl | 16 (Heartbleed, CCS injection, FREAK, CVE-2016-2107, CVE-2022-0778 and the 22 Sep 2016 advisory) |
| busybox | 15 (CVE-2021-42373 to 42386 with their exact affected ranges, CVE-2022-48174) |
| dnsmasq | 12 (DNSpooq, CVE-2021-3448, and the CVE-2017-14491 to 14496 / 13704 set) |
| miniupnpd | 5 (CVE-2019-12107 to 12111) |
| linux-kernel | 4 (Dirty COW, Dirty Pipe, SACK Panic and SACK Slowness) |
| dropbear, curl, openssh | 3 each |
| lighttpd, nginx | 2 each |
| uclibc, mini_httpd, iptables | 1 each |

A match means the component version lies in a vulnerable range. Vendor patches and build options are not evaluated; `condition` marks bugs that also need a specific applet, feature or configuration.

---

## report

### Purpose
Human-readable and JSON reports from one `analysis_result_t`.

### Header
`engine/include/automata/report.h`

### Types
`analysis_result_t` aggregates the file name, size, SHA-256, overall entropy, string count and analysis time, plus pointers and counts for signature findings, image headers, extractions, ELFs, secrets, components and CVE matches, the extraction and tree statistics (`extraction_ran`, `tree_files_scanned`, `tree_files_skipped`, `nested_extractions`, `tree_truncated`) and `show_all_findings` (set by `-v`).

### Functions
- `report_human(&result, out_path)` writes the terminal report (stdout when `out_path` is NULL). Sections: header block; image headers; signature findings (hits below 0.5 confidence hidden, findings inside a validated container folded, runs of four or more of the same type grouped, all shown with `-v`); extractions with the extracted-tree summary; ELFs (counts, hardening summary, files with NX disabled, per-file lines, relocatable objects only with `-v`); binary review; secrets (identical lines per file grouped, certificates listed separately in "Embedded certificates"). The CLI then prints the entropy sparkline, the SBOM and the CVE matches (with `requires:` for conditional entries).
- `report_json(&result, out_path)` writes one JSON object.
- `report_print_safe(f, s)` prints with control characters replaced by `?`; `report_json_string(f, s)` prints a quoted, escaped JSON string.

### JSON layout
Top-level keys: `filename`, `file_size`, `analysis_time_secs`, `overall_entropy`, `num_strings`, `sha256`, `findings` (signature hits: `offset`, `label`, `confidence`, `length`), `extraction_ran`, `tree`, `image_headers`, `extractions`, `elfs` (path, class, endianness, arch, hardening flags and verdict strings, `risk`, `risk_note`), `secrets` (`source`, `offset`, `type`, `description`, `confidence`), `components` (with `location`) and `cves` (with `condition`).

Known issue: the secret `description` is written without escaping, so a description containing a double quote (the "Default password hash (MD5 of "password")" finding) makes the JSON invalid.

---

## main (CLI)

### Purpose
Command-line entry point (`engine/src/main.c`).

### Subcommands
- `scan <file> [-j] [-e] [-r] [-v] [-o DIR]`: full analysis; `-r` implies `-e`; `-j` selects JSON; `-v` adds progress on stderr and shows everything in the report.
- `extract <file> [-o DIR] [-r]`: detection and extraction only; with `-r` nested archives are unpacked too (no analysis).
- `info <file>`: file size, SHA-256, entropy and signature count.
- `test`: runs the self-tests (`run_all_tests()`), exit status 0 when all pass.
- `version`, `help`.

The default output directory is `<file>.extracted/`.

---

## test

### Purpose
The built-in self-test suite: 37 tests in `engine/src/test.c`, with real filesystem fixtures in `engine/src/test_fixtures.h`. Run it with `automata test` or `ctest --test-dir build`. See the table in the [README](../README.md#testing) for what each test covers and [contributing.md](contributing.md#adding-tests) for how to add one.
