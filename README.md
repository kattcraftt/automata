# automata

**automata** is a high-performance native firmware analysis engine written in C. It provides deep inspection of firmware blobs, unpacks the filesystems and archives inside them, and reports embedded secrets, components and known vulnerabilities.

```
             ___         __                   __
            / _ | __ __ / /_ ___  __ _  ___  / /_ ___ _
           / __ |/ // // __// _ \/  ' \/ _ `/ __// _ `/
          /_/ |_|\_,_/ \__/ \___/_/_/_/\_,_/\__/ \_,_/
             firmware analysis engine v0.2.0
```

---

> [!WARNING]
> **Work in progress (v0.2.x, pre-alpha).** automata is under active development and results can be incomplete or wrong.
> Vulnerability matching compares component versions with a small built-in table and does not know about vendor patches or
> backports, and the binary review is an import-level heuristic. Treat every finding as a lead to verify, not a verdict.
> See [Known limitations](#known-limitations) and the [roadmap](docs/roadmap.md).

---

## Features

- **Header-validated signature scanning (23 signatures):** a binary pattern matcher for firmware formats and containers. Short or collision-prone magic numbers are checked against real header fields, so random bytes in compressed data do not become findings.
  - Compressed streams: GZIP, LZMA (raw), XZ, Bzip2, Zstandard, LZ4 frame, ZIP, 7-Zip
  - Filesystems: SquashFS (little-endian, big-endian, LZMA variant), JFFS2 (little- and big-endian), CramFS, UBIFS, UBI images
  - Executables and bootloaders: ELF (32/64-bit), PE/COFF, U-Boot legacy images, Android boot images
  - Structured data: Device Tree Blobs, cpio (newc), PEM
- **Image header verification:** Netgear CHK, Broadcom TRX (v1/v2) and U-Boot uImage headers are parsed and their checksums verified. A corrupt or truncated image (for example a bad flash dump) is reported, and the headers give exact partition offsets.
- **Shannon entropy analysis and sparkline:** sliding-window entropy (0.0 to 8.0 bits/byte) rendered as an inline sparkline to show compressed, encrypted and padded regions.
- **Extraction:** GZIP, LZMA/XZ, Bzip2\*, Zstandard\* and LZ4\* streams, SquashFS (via `unsquashfs`), CramFS (via `fsck.cramfs`), JFFS2 (native reader: zlib, rtime and uncompressed nodes) and UBI/UBIFS (via `ubireader_extract_files`). \*compiled in when the library is found at configure time. Each decompressed stream is capped at 256 MB.
- **Recursive scanning of unpacked trees (`-r`):** ELF, secret and SBOM analysis run on every extracted file with results attributed to their path, and nested gzip/xz/lzma/bzip2/zstd/lz4/SquashFS/CramFS/JFFS2/UBI containers are unpacked up to 4 levels deep. Symlinks are never followed and scans are bounded by file-count, file-size and total-byte limits.
- **ELF security auditing:** architecture, endianness and file kind (executable, PIE, shared object, relocatable), with NX (`PT_GNU_STACK`), PIE, RELRO (partial/full via `DT_BIND_NOW`) and symbol stripping reported only where they apply (kernel modules do not get meaningless verdicts).
- **Binary review:** executables are rated from their dynamic imports and strings (found through `PT_DYNAMIC`, so stripped section headers do not matter): a small unrecognised binary that accepts connections, redirects stdio and executes programs is flagged as a bind-shell shape; network services that call `system()`/`popen()` are flagged as command-injection surface.
- **17-pattern secret scanner:** table-driven credential detection with validation to keep false positives down:
  - RSA, EC, DSA and generic PEM private keys (a base64 body is required, so header strings inside TLS libraries are ignored), SSH keys, X.509 certificates
  - AWS access key IDs (word boundaries and character set checked)
  - Password, token and API key assignments (a literal value must follow; `$var`, `%s`, `cf.field.value` and UI label text are rejected; keyword patterns are skipped in compiled binaries and web UI files)
  - Shadow entries (`root:$`) and administrative accounts (`admin:`, `/etc/group` style lines ignored)
  - MD5 hashes of well-known default passwords (such as `password` and `admin`) are recognised as default credentials
- **Software Bill of Materials:** version strings for 15 component families (Linux kernel, BusyBox, OpenSSL, Dropbear, OpenSSH, lighttpd, nginx, mini_httpd, dnsmasq, iptables, uClibc, musl, curl, mbed TLS, MiniUPnPd) plus the OpenWrt package database (`usr/lib/opkg/status`), which lists every installed package with its exact version.
- **Offline CVE correlation:** 68 CVEs (101 per-branch version rows) for the Linux kernel, OpenSSL, BusyBox, dnsmasq, MiniUPnPd, Dropbear, OpenSSH, nginx, lighttpd, curl, iptables, uClibc and mini_httpd, checked against published affected ranges (introduced and fixed versions, per stable branch where backports exist). Entries that only apply with a given applet, feature or configuration show `requires: ...`.
- **Hashing:** FIPS 180-4 SHA-256 and 32-bit FNV-1a.
- **Two report formats:** a human-readable terminal report (compact by default, complete with `-v`) and JSON output for pipelines. Terminal output escapes untrusted file names.
- **37 built-in self-tests:** runnable directly with `automata test`.

---

## Supported formats

| Format | How it is recognised | Extraction |
| ------ | -------------------- | ---------- |
| GZIP | header flags (method, reserved bits, XFL, OS) | native (zlib) |
| XZ | stream flags and check type | native (liblzma) |
| LZMA (raw stream) | properties byte, dictionary size, size field, first range-coder byte | native (liblzma) |
| Bzip2 | `BZh`, level digit and block signature | libbz2 (optional) |
| Zstandard | frame descriptor | libzstd (optional) |
| LZ4 frame | frame descriptor flags | liblz4 (optional) |
| SquashFS v4 (LE/BE) | superblock: version, block size and log, compression id, `bytes_used` within the file | `unsquashfs` |
| CramFS (little-endian) | `Compressed ROMFS` signature, size from header | `fsck.cramfs` |
| JFFS2 (LE/BE) | node type, length and header CRC | native reader |
| UBI image | erase-counter header CRC | `ubireader_extract_files` |
| UBIFS | magic only | through the UBI image that contains it |
| ELF, PE/COFF, DTB, cpio, U-Boot | header fields (U-Boot: header CRC) | detection only |
| ZIP, 7-Zip, Android boot, PEM, SquashFS LZMA variant | magic only | not extracted |
| Netgear CHK, Broadcom TRX, U-Boot uImage | header fields and checksums | headers parsed and verified, payload found by the signatures above |

---

## Project Structure

```
automata/
├── CMakeLists.txt
├── LICENSE
├── VERSION
├── README.md
├── .github/workflows/ci.yml
├── engine/
│   ├── CMakeLists.txt
│   ├── include/automata/     # 16 headers
│   │   ├── automata.h        # Master header
│   │   ├── util.h
│   │   ├── entropy.h
│   │   ├── elf.h
│   │   ├── strings.h
│   │   ├── identify.h
│   │   ├── extract.h
│   │   ├── fsextract.h
│   │   ├── fwhdr.h
│   │   ├── tree.h
│   │   ├── secrets.h
│   │   ├── hash.h
│   │   ├── report.h
│   │   ├── squashfs.h
│   │   ├── sbom.h
│   │   └── cve.h
│   ├── src/                  # 17 source files
│   │   ├── main.c
│   │   ├── util.c
│   │   ├── entropy.c
│   │   ├── elf.c
│   │   ├── strings.c
│   │   ├── identify.c
│   │   ├── extract.c
│   │   ├── fsextract.c
│   │   ├── fwhdr.c
│   │   ├── tree.c
│   │   ├── secrets.c
│   │   ├── hash.c
│   │   ├── report.c
│   │   ├── squashfs.c
│   │   ├── sbom.c
│   │   ├── cve.c
│   │   ├── test.c
│   │   └── test_fixtures.h   # small real JFFS2/CramFS/UBI images for the tests
│   └── asm/entropy_x86_64.S  # x86-64 routine, assembled on x86-64 hosts but not called yet
├── ml/
├── platform/
├── scripts/bootstrap.sh
└── docs/
```

---

## Installation & Build Instructions

### 1. Install Dependencies

Required: a C17 compiler, CMake 3.16+, zlib and liblzma. Everything else is optional and only changes what can be unpacked.

| Optional piece | Needed for |
| -------------- | ---------- |
| `libbz2`, `libzstd`, `liblz4` development files | Bzip2, Zstandard and LZ4 extraction (detected by CMake) |
| `squashfs-tools` (`unsquashfs`) | SquashFS extraction |
| `util-linux` (`fsck.cramfs`) | CramFS extraction |
| `ubi_reader` (`pip install ubi_reader`) | UBI/UBIFS extraction |

**Arch Linux:**

```bash
sudo pacman -S base-devel cmake zlib xz bzip2 zstd lz4 squashfs-tools util-linux
pip install ubi_reader        # optional, for UBI/UBIFS
```

**Ubuntu / Debian:**

```bash
sudo apt install build-essential cmake zlib1g-dev liblzma-dev libbz2-dev libzstd-dev liblz4-dev squashfs-tools util-linux
pip install ubi_reader        # optional, for UBI/UBIFS
```

`./scripts/bootstrap.sh` installs the core dependencies (compiler, CMake, zlib, liblzma, squashfs-tools); install the optional codec libraries and `ubi_reader` yourself.

### 2. Configure & Build

```bash
# Configure the build system (Debug or Release)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug

# Compile using all available CPU cores
cmake --build build -j$(nproc)
```

The configure step prints which optional codecs were found (`automata optional codecs: bzip2=... zstd=... lz4=...`).

The build produces:

- `build/engine/automata` — CLI executable with embedded test suite
- `build/engine/libautomata.so` — Shared library for API integration

### 3. Run Self-Tests

```bash
automata test   # or: ./build/engine/automata test
```

### 4. Install (Optional)

Install the binary to `~/.local/bin` (or custom prefix set via `CMAKE_INSTALL_PREFIX`):

```bash
cmake --install build
```

Ensure `~/.local/bin` is in your `$PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

---

## CLI Usage

```
automata scan <file> [-j] [-e] [-r] [-v] [-o DIR]   Full analysis
automata test                                       Run the self-tests
automata extract <file> [-o DIR] [-r]               Extract only
automata info <file>                                Quick file info
automata version                                    Print version
automata help                                       Help
```

### Options

| Flag | Argument | Description                                                                                         |
| ---- | -------- | --------------------------------------------------------------------------------------------------- |
| `-j` | None     | Machine-readable JSON output (a single JSON object on stdout)                                       |
| `-e` | None     | Extract identified containers to disk and analyze the unpacked files                                |
| `-r` | None     | Recursive: also unpack archives found inside extracted files (implies `-e`)                         |
| `-v` | None     | Verbose: progress on stderr, and the report shows everything (low-confidence signatures, container internals, relocatable ELF objects) |
| `-o` | `DIR`    | Output directory for extractions (default: `<file>.extracted/`)                                     |

Without `-e` or `-r` the scan covers only the raw image, so anything inside a compressed filesystem (most secrets, binaries and components) is not seen. `extract -r` unpacks nested archives without analyzing them.

### Safety and limits

- Extraction output is bounded: 256 MB per decompressed stream, and for extracted trees a maximum nesting depth of 4, 64 MiB per file, 200,000 files and 4 GiB of scanned plus decompressed data. If a limit is hit, the report says the results are incomplete.
- Only regular files in extracted trees are read; symlinks, devices and sockets are never followed.
- External tools (`unsquashfs`, `fsck.cramfs`, `ubireader_extract_files`) are started directly, never through a shell.
- The JFFS2 reader drops entries whose names contain `/`, `.` or `..` and never places files under a symlink, so a hostile image cannot write outside the output directory.
- Paths from firmware are escaped before they reach the terminal.

---

## Testing

The test runner is compiled directly into the binary and executed via `automata test`. The 37 tests cover algorithms, bounds safety, parser validation against real filesystem images, and detection regressions taken from real firmware scans:

| #   | Test | Area | What it checks |
| --- | ---- | ---- | -------------- |
| 1 | `test_entropy_zeros` | Entropy | Entropy of an all-zero buffer is exactly `0.0000`. |
| 2 | `test_entropy_uniform` | Entropy | A uniform distribution of all 256 byte values gives maximum entropy (`~8.0000`). |
| 3 | `test_entropy_histogram` | Entropy | 256-bin histogram on a non-uniform buffer. |
| 4 | `test_string_extract` | Strings | Printable runs at or above the minimum length are found, short runs are filtered. |
| 5 | `test_identify_scan` | Identification | Valid GZIP, ELF and U-Boot headers are reported at the right offsets and types. |
| 6 | `test_identify_rejects_noise` | Identification | Bare 2-3 byte magics in noise (gzip, MZ, JFFS2, ELF, LZMA) produce no findings. |
| 7 | `test_identify_jffs2_crc` | Identification | A JFFS2 node with a correct header CRC scores 1.0. |
| 8 | `test_squashfs_validation` | Identification | SquashFS superblock accepted only with sane fields and `bytes_used` inside the buffer. |
| 9 | `test_elf_validation` | ELF | A bare `\x7fELF` is rejected; a valid ARM header is parsed. |
| 10 | `test_extract_gzip_roundtrip` | Extraction | A gzip stream inside a buffer is found and decompressed to the original bytes. |
| 11 | `test_tree_scan` | Tree scan | ELF, secret and SBOM results are attributed to paths, symlinks are skipped, nested archives are unpacked with `-r`. |
| 12 | `test_report_escaping` | Report | JSON and terminal escaping of hostile strings. |
| 13 | `test_secrets_scan` | Secrets | A PEM private key with a body is found at the right offset and type. |
| 14 | `test_hash_fnv1a` | Hashing | FNV-1a known vectors. |
| 15 | `test_bounds_readers` | Utilities | Little/big-endian readers and out-of-bounds guards. |
| 16 | `test_sha256` | Hashing | SHA-256 against the empty-string vector. |
| 17 | `test_sbom_scan` | SBOM | `BusyBox v1.30.1` is extracted as `busybox 1.30.1`. |
| 18 | `test_cve_check` | CVE | Heartbleed on OpenSSL `1.0.1f`. |
| 19 | `test_cve_no_false_positives` | CVE | Version ranges exclude patched and not-yet-affected versions (for example Dirty Pipe on 4.9.152, Heartbleed on 0.9.8). |
| 20 | `test_cve_true_positives` | CVE | Affected versions still match. |
| 21 | `test_cve_iotgoat_ranges` | CVE | Published ranges for BusyBox 4237x/4238x, dnsmasq, MiniUPnPd, kernel branches and OpenSSL, plus carried conditions. |
| 22 | `test_secrets_false_positives` | Secrets | Header-only PEM, `$var`, `%s` and keyword matches inside binaries are rejected. |
| 23 | `test_elf_kinds` | ELF | Relocatable objects, shared objects, PIE and executables get the right NX/PIE/RELRO verdicts. |
| 24 | `test_sbom_opkg` | SBOM | OpenWrt package database parsing and name mapping. |
| 25 | `test_counts_are_clamped` | Safety | Scanners never report more results than the caller's array can hold. |
| 26 | `test_mkdirp` | Utilities | Long paths are created and failures are reported. |
| 27 | `test_report_findings_layout` | Report | Container internals are folded, runs are grouped, low-confidence findings hidden unless `-v`. |
| 28 | `test_fwhdr_netgear_known_answer` | Image headers | Checksum of a real Netgear R7000 CHK header. |
| 29 | `test_fwhdr_chk_trx` | Image headers | CHK and TRX verification, partition offsets, and detection of a flipped byte. |
| 30 | `test_fwhdr_uimage` | Image headers | uImage header and data CRCs; stray magic is ignored. |
| 31 | `test_binary_review` | Binary review | Bind-shell shape, known services, clients, BusyBox and shared objects are rated correctly. |
| 32 | `test_secrets_netgear_regressions` | Secrets | False positives found in a real Netgear scan stay fixed (JS member access, UI labels, AWS-key look-alikes, group entries). |
| 33 | `test_jffs2_extract` | Extraction | Real `mkfs.jffs2` images (little-endian, big-endian, rtime) extract to the source tree. |
| 34 | `test_jffs2_hostile` | Extraction | Path traversal and symlink-parent attacks in a JFFS2 image write nothing outside the output directory. |
| 35 | `test_cramfs` | Extraction | CramFS size and detection; extraction when `fsck.cramfs` is installed. |
| 36 | `test_ubi_header` | Identification | A real UBI erase-counter header is accepted, a corrupted one rejected. |
| 37 | `test_codecs` | Extraction | Bzip2, Zstandard and LZ4 round trips for the codecs that were compiled in. |

Running all tests:

```bash
automata test
```

Expected output ends with:

```
37/37 tests passed
```

Some tests print `(extraction skipped: ...)` or report fewer codecs when an optional tool or library is missing; that is not a failure.

---

## Known limitations

- **CVE matching is by version only.** The built-in table is small and compares component versions with published ranges. Vendor patches, backports and build options are not evaluated, so a match means "this version is in a vulnerable range", not "this device is exploitable". The `requires:` note marks bugs that also need a specific applet, feature or configuration.
- **The SBOM can be noisy.** On OpenWrt images every installed package becomes a component, including ones with date or `git` versions that no CVE row can match.
- **Binary review is a heuristic.** It looks at imported functions and strings, not call sites or data flow; it indicates capability, not malicious behaviour.
- **Some extractions fail without a message.** A missing external tool (`unsquashfs`, `fsck.cramfs`, `ubireader_extract_files`) or an unsupported compression simply leaves that container unpacked. JFFS2 nodes compressed with LZO, LZMA or dynrubin are skipped and the affected files come out zero-filled. CramFS is supported in little-endian form only.
- **Nested archives are found only at offset 0 of a file.** A filesystem embedded further inside an extracted blob is not opened.
- **Identical findings are listed per file.** The same secret in two files appears twice.
- **JSON: a finding whose description contains a double quote produces invalid JSON.** This affects the "Default password hash (MD5 of "password")" description, so `-j` output can be unparseable on images that contain such a hash. The text report is not affected.
- **Short signature matches need `-v` to inspect.** Low-confidence signature hits are hidden from the default report.

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
