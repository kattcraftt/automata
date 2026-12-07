# Engine Design

## Overview
Automata is a high-performance firmware analysis engine. Given one firmware file it identifies the containers and filesystems inside it, unpacks them, and reports hardening of the binaries, embedded secrets, software components and known vulnerabilities. See [architecture.md](architecture.md) for the full technical description and [modules.md](modules.md) for the API of each module.

## Module Descriptions
- **engine**: the C17 core (implemented). Detection with header validation, extraction (stream codecs, SquashFS, CramFS, JFFS2, UBI), ELF analysis and binary review, secret detection, SBOM and CVE correlation, image header verification, reporting, and a built-in test suite. One x86-64 assembly routine is assembled into the build but not used yet.
- **ml**: a Python scaffold for machine-learning models (planned; not connected to the engine).
- **platform**: a FastAPI/Celery/PostgreSQL/Redis scaffold for a web platform (planned; not connected to the engine).

## Data Flow (implemented, command line)
1. `automata scan <file> -r` maps the firmware file and computes its SHA-256 and entropy.
2. The signature scanner finds validated containers and filesystems; vendor image headers (Netgear CHK, Broadcom TRX, U-Boot uImage) are parsed and their checksums verified.
3. Containers are extracted to disk, and the extracted files (and nested archives, with `-r`) are walked: ELF hardening and binary review, secret scanning and SBOM detection run per file, with results attributed to their path.
4. Detected components are matched against the built-in vulnerability table by version range.
5. A human-readable report is printed, or one JSON object with `-j`.

The analysis is offline and deterministic: the result depends only on the input and the built-in tables.

## Planned Data Flow (platform)
1. Firmware is uploaded to the Platform API.
2. A Celery worker picks up the task and runs the engine on the file.
3. The engine's JSON result is stored in the PostgreSQL database.
4. The platform serves the results and triggers new engine runs.

## ML/Platform Integration Points (planned)
- The engine and the other layers meet at structured data (JSON), not shared memory.
- A Python bridge over `libautomata.so` is planned for the ML layer; classifiers would consume engine output (entropy windows, component and binary features) rather than raw firmware.
- The platform API would provide the results view and trigger engine runs.
