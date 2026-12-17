/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#define _GNU_SOURCE
#include "automata/automata.h"
#include "automata/squashfs.h"
#include "automata/sbom.h"
#include "automata/cve.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int run_all_tests(void);

static void print_banner(void) {
    printf("   ___         __                   __\n");
    printf("  / _ | __ __ / /_ ___  __ _  ___  / /_ ___ _\n");
    printf(" / __ |/ // // __// _ \\/  ' \\/ _ `/ __// _ `/\n");
    printf("/_/ |_|\\_,_/ \\__/ \\___/_/_/_/\\_,_/\\__/ \\_,_/\n");
    printf("   firmware analysis engine v%s\n\n", AUTOMATA_VERSION);
}

static void print_usage(const char *prog) {
    printf("Usage: %s <firmware> [options]\n", prog);
    printf("       %s <command> [arguments]\n\n", prog);
    printf("Firmware analysis:\n");
    printf("  %s <file> [options]\n", prog);
    printf("\nCommands:\n");
    printf("  test                                       Run self-tests\n");
    printf("  extract <file> [-o DIR] [-r]               Extract only\n");
    printf("  info <file>                                Quick file info\n");
    printf("  version                                    Version\n");
    printf("  help                                       Help\n\n");
    printf("Options:\n");
    printf("  -j, --json         Write complete JSON to stdout\n");
    printf("  -v, --verbose      Show every report section in detail\n");
    printf("  --all              Show every report section\n");
    printf("  --headers, -headers       Show firmware/image headers\n");
    printf("  --signatures, -signatures Show signature findings\n");
    printf("  --elf, -elf               Show ELF analysis and hardening\n");
    printf("  --binary-review, -binary-review  Show executable behavior review\n");
    printf("  --secrets, -secrets         Show credentials and embedded certificates\n");
    printf("  --sbom, -sbom               Show detected software components\n");
    printf("  --cves, -cves               Show CVE correlation candidates\n");
    printf("  --entropy, -entropy         Show entropy map\n");
    printf("  --extractions, -extractions Show extraction results\n");
    printf("  -e          Extract found compressed regions\n");
    printf("  -r, --recursive  Recursively unpack archives found inside extracted files (implies -e)\n");
    printf("  -o DIR      Output directory (default: <file>.extracted/)\n");
    printf("  -q          Quiet: do not print the report to the terminal (use with the options below)\n");
    printf("  --report-dir DIR   Write both complete reports under DIR (relative to the firmware directory)\n");
    printf("  --output FILE      Write a report; .json selects JSON, otherwise text\n");
    printf("  --txt FILE         Write the complete text report to FILE (alias)\n");
    printf("  --json-out FILE    Write the complete JSON report to FILE (alias)\n");
    printf("  -h, --help         Show this help\n");
    printf("Environment:\n");
    printf("  AUTOMATA_CVE_DB  Local SQLite OSV + NVD mirror (default: ~/.local/share/automata/vulnerabilities.db)\n");
    printf("Update mirrors:\n");
    printf("  python3 tools/sync_osv_mirror.py\n");
    printf("  python3 tools/sync_nvd_mirror.py --all-years\n");
}


/* Resolve a relative report directory beside the input firmware, not the caller cwd. */
static int resolve_report_dir(const char *input, const char *requested, char *out, size_t out_size) {
    if (!requested || !*requested || requested[0] == '/') {
        if (!requested || !*requested) return -1;
        return snprintf(out, out_size, "%s", requested) >= (int)out_size ? -1 : 0;
    }
    const char *slash = strrchr(input, '/');
    if (!slash) return snprintf(out, out_size, "%s", requested) >= (int)out_size ? -1 : 0;
    size_t parent_len = (size_t)(slash - input);
    if (parent_len == 0) parent_len = 1;
    int n = snprintf(out, out_size, "%.*s/%s", (int)parent_len, input, requested);
    return n < 0 || (size_t)n >= out_size ? -1 : 0;
}

static int cmd_firmware(int argc, char **argv) {
    int json_mode = 0;
    int extract_mode = 0;
    int recursive_mode = 0;
    int verbose = 0;
    const char *outdir = NULL;
    const char *input_file = NULL;
    const char *report_dir = NULL, *txt_path = NULL, *json_path = NULL, *output_path = NULL;
    unsigned int selected_sections = 0;
    int explicit_sections = 0;
    int quiet = 0;

    /* ── Parse CLI arguments ── */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-j") == 0 || strcmp(argv[i], "--json") == 0) {
            json_mode = 1;
        } else if (strcmp(argv[i], "--all") == 0) {
            selected_sections = REPORT_SECTION_ALL; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--headers") == 0 || strcmp(argv[i], "-headers") == 0)) {
            selected_sections |= REPORT_SECTION_HEADERS; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--signatures") == 0 || strcmp(argv[i], "-signatures") == 0)) {
            selected_sections |= REPORT_SECTION_SIGNATURES; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--extractions") == 0 || strcmp(argv[i], "-extractions") == 0)) {
            selected_sections |= REPORT_SECTION_EXTRACTIONS; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--elf") == 0 || strcmp(argv[i], "-elf") == 0)) {
            selected_sections |= REPORT_SECTION_ELF; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--binary-review") == 0 || strcmp(argv[i], "-binary-review") == 0)) {
            selected_sections |= REPORT_SECTION_BINARY_REVIEW; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--secrets") == 0 || strcmp(argv[i], "-secrets") == 0)) {
            selected_sections |= REPORT_SECTION_SECRETS; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--entropy") == 0 || strcmp(argv[i], "-entropy") == 0)) {
            selected_sections |= REPORT_SECTION_ENTROPY; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--sbom") == 0 || strcmp(argv[i], "-sbom") == 0)) {
            selected_sections |= REPORT_SECTION_SBOM; explicit_sections = 1;
        } else if ((strcmp(argv[i], "--cves") == 0 || strcmp(argv[i], "-cves") == 0) || strcmp(argv[i], "--cve") == 0 || strcmp(argv[i], "-cve") == 0) {
            selected_sections |= REPORT_SECTION_CVES; explicit_sections = 1;
        } else if (strcmp(argv[i], "-e") == 0) {
            extract_mode = 1;
        } else if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--recursive") == 0) {
            recursive_mode = 1;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            outdir = argv[++i];
        } else if (strcmp(argv[i], "-q") == 0) {
            quiet = 1;
        } else if (strcmp(argv[i], "--report-dir") == 0 && i + 1 < argc) {
            report_dir = argv[++i];
        } else if (strcmp(argv[i], "--txt") == 0 && i + 1 < argc) {
            txt_path = argv[++i];
        } else if (strcmp(argv[i], "--json-out") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] != '-') {
            if (input_file) {
                fprintf(stderr, "Unexpected extra argument: %s\n", argv[i]);
                print_usage(argv[0]);
                return 2;
            }
            input_file = argv[i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!input_file) {
        fprintf(stderr, "Error: no input file specified for scan.\n\n");
        print_usage(argv[0]);
        return 2;
    }
    if (recursive_mode) extract_mode = 1;

    if (!json_mode && !quiet) {
        print_banner();
    }

    /* ── Start timing ── */
    struct timespec ts_start, ts_end;
    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    /* ── Map input file ── */
    mapped_file_t mf;
    if (map_file(input_file, &mf) != 0) {
        fprintf(stderr, "Error: failed to open '%s'\n", input_file);
        return 1;
    }

    if (verbose) {
        fprintf(stderr, "[*] Loaded %s (%zu bytes)\n", input_file, mf.size);
    }

    /* ── Initialize result struct ── */
    analysis_result_t res;
    memset(&res, 0, sizeof(res));
    safe_strncpy(res.filename, input_file, sizeof(res.filename));
    res.file_size = mf.size;
    res.extraction_ran = extract_mode;
    res.show_all_findings = verbose;
    res.display_sections = explicit_sections ? selected_sections : (verbose ? REPORT_SECTION_ALL : 0);

    /* ── SHA-256 ── */
    sha256_hash(mf.data, mf.size, res.sha256);

    /* ── Overall entropy ── */
    res.overall_entropy = entropy_calculate(mf.data, mf.size);

    if (verbose) {
        fprintf(stderr, "[*] Entropy: %.4f\n", res.overall_entropy);
    }

    /* ── Entropy sliding map ── */
    entropy_map_t emap;
    memset(&emap, 0, sizeof(emap));
    size_t win = (mf.size > 2048) ? (mf.size / 64) : (mf.size > 64 ? 64 : mf.size);
    if (win == 0) win = 1;
    entropy_sliding_map(mf.data, mf.size, win, win, &emap);

    /* ── Signature identification ── */
    finding_t findings[4096];
    size_t num_findings = 0;
    identify_scan(mf.data, mf.size, findings, 4096, &num_findings);
    res.findings = findings;
    res.num_findings = num_findings;

    if (verbose) {
        fprintf(stderr, "[*] Found %zu signatures\n", num_findings);
    }

    /* ── Extraction (if -e) ── */
    extract_result_t extractions[256];
    size_t num_extractions = 0;
    extract_note_t notes[32];
    size_t num_notes = 0;
    if (extract_mode) {
        char default_outdir[512];
        if (!outdir) {
            snprintf(default_outdir, sizeof(default_outdir), "%s.extracted", input_file);
            outdir = default_outdir;
        }
        extract_all_ex(mf.data, mf.size, outdir, extractions, 256, &num_extractions, notes, 32, &num_notes);
        res.extractions = extractions;
        res.num_extractions = num_extractions;
        res.notes = notes;
        res.num_notes = num_notes;

        if (verbose) {
            fprintf(stderr, "[*] Extracted %zu regions to %s\n", num_extractions, outdir);
        }
    }

    /* Result arrays are on the heap: extracted trees can hold hundreds of ELFs and findings. */
    enum { MAX_ELFS = 4096, MAX_SECRETS = 4096, RAW_MAX_SECRETS = 1024, MAX_COMPONENTS = 1024, RAW_MAX_COMPONENTS = 256, MAX_CVES = 4096 };
    elf_info_t *elfs = calloc(MAX_ELFS, sizeof(*elfs));
    secret_finding_t *secrets = calloc(MAX_SECRETS, sizeof(*secrets));
    component_t *components = calloc(MAX_COMPONENTS, sizeof(*components));
    cve_entry_t *cves = calloc(MAX_CVES, sizeof(*cves));
    if (!elfs || !secrets || !components || !cves) {
        fprintf(stderr, "Error: out of memory\n");
        free(elfs); free(secrets); free(components); free(cves);
        unmap_file(&mf);
        return 1;
    }

    /* ── ELF binary detection ── */
    size_t num_elfs = 0;
    if (mf.size >= 4) {
        for (size_t i = 0; i <= mf.size - 4 && num_elfs < MAX_ELFS; i++) {
            if (mf.data[i] == 0x7f && mf.data[i+1] == 'E' &&
                mf.data[i+2] == 'L' && mf.data[i+3] == 'F') {
                if (elf_parse_buf(mf.data + i, mf.size - i, &elfs[num_elfs]) == 0) {
                    num_elfs++;
                }
            }
        }
    }
    res.elfs = elfs;
    res.num_elfs = num_elfs;
    const size_t raw_elfs = num_elfs;

    /* ── Secrets scan ── */
    size_t num_secrets = 0;
    secrets_scan(mf.data, mf.size, secrets, RAW_MAX_SECRETS, &num_secrets);
    res.secrets = secrets;
    res.num_secrets = num_secrets;
    const size_t raw_secrets = num_secrets;

    /* ── String extraction (count only) ── */
    res.num_strings = string_count(mf.data, mf.size, 4);

    /* ── SBOM component detection ── */
    size_t num_components = 0;
    sbom_scan(mf.data, mf.size, components, RAW_MAX_COMPONENTS, &num_components);

    /* ── Extracted trees: ELF / secrets / SBOM on the unpacked files (and nested archives with -r) ── */
    if (extract_mode) {
        tree_limits_t lim;
        tree_limits_default(&lim);
        lim.recursive = recursive_mode;

        tree_results_t tr;
        memset(&tr, 0, sizeof(tr));
        tr.elfs = elfs;             tr.max_elfs = MAX_ELFS;             tr.num_elfs = num_elfs;
        tr.secrets = secrets;       tr.max_secrets = MAX_SECRETS;       tr.num_secrets = num_secrets;
        tr.components = components; tr.max_components = MAX_COMPONENTS; tr.num_components = num_components;

        for (size_t i = 0; i < num_extractions; i++) {
            tree_scan(outdir, extractions[i].path, &lim, &tr);
        }
        num_elfs = tr.num_elfs;
        num_secrets = tr.num_secrets;
        num_components = tr.num_components;
        res.num_elfs = num_elfs;
        res.num_secrets = num_secrets;
        res.tree_files_scanned = tr.files_scanned;
        res.tree_files_skipped = tr.files_skipped;
        res.nested_extractions = tr.nested_extractions;
        res.tree_truncated = tr.truncated;

        if (verbose) {
            fprintf(stderr, "[*] Extracted trees: %zu files scanned (%zu nested archives unpacked) -> +%zu ELFs, +%zu secrets\n",
                    tr.files_scanned, tr.nested_extractions, tr.num_elfs - raw_elfs, tr.num_secrets - raw_secrets);
        }
    }

    /* ── CVE correlation ── */
    size_t num_cves = 0;
    if (num_components > 0) {
        cve_check(components, num_components, cves, MAX_CVES, &num_cves);
    }

    /* ── Finalize timing ── */
    clock_gettime(CLOCK_MONOTONIC, &ts_end);
    res.analysis_time_secs = (double)(ts_end.tv_sec - ts_start.tv_sec) +
                             (double)(ts_end.tv_nsec - ts_start.tv_nsec) / 1e9;

    fwhdr_t *hdrs = calloc(32, sizeof(*hdrs));
    size_t num_hdrs = 0;
    if (hdrs) fwhdr_analyze(mf.data, mf.size, hdrs, 32, &num_hdrs);
    res.headers = hdrs;
    res.num_headers = num_hdrs;

    res.components = components;
    res.num_components = num_components;
    res.cves = cves;
    res.num_cves = num_cves;
    res.entropy_values = emap.values;
    res.entropy_count = emap.count;
    res.entropy_window = win;
    res.engine_version = AUTOMATA_VERSION;
    res.dataset_version = cve_dataset_version();
    res.dataset_records = cve_dataset_size();

    if (verbose) {
        fprintf(stderr, "[*] Raw image: %zu ELF binaries, %zu secrets, %zu image headers\n", raw_elfs, raw_secrets, num_hdrs);
        fprintf(stderr, "[*] Totals: %zu ELFs, %zu secret matches, %zu components, %zu CVE correlation candidates, %zu extractions (%zu not unpacked)\n",
                num_elfs, num_secrets, num_components, num_cves, num_extractions, num_notes);
    }

    /* ── Output ── */
    if (!quiet) {
        if (json_mode) report_json(&res, NULL);
        else report_human(&res, NULL);
    }

    /* Report files always carry the complete detail (nothing folded), whatever the terminal shows. */
    char resolved_report_dir[1100], dir_txt[1400], dir_json[1400];
    if (report_dir) {
        const char *base = strrchr(input_file, '/');
        base = base ? base + 1 : input_file;
        if (resolve_report_dir(input_file, report_dir, resolved_report_dir, sizeof(resolved_report_dir)) != 0) {
            fprintf(stderr, "Error: report directory path is too long\n");
        } else {
            size_t report_dir_len = strlen(resolved_report_dir);
            while (report_dir_len > 1 && resolved_report_dir[report_dir_len - 1] == '/')
                resolved_report_dir[--report_dir_len] = '\0';
            if (mkdirp(resolved_report_dir) != 0) {
                fprintf(stderr, "Error: cannot create report directory %s\n", resolved_report_dir);
            } else {
            snprintf(dir_txt, sizeof(dir_txt), "%s/%s.report.txt", resolved_report_dir, base);
            snprintf(dir_json, sizeof(dir_json), "%s/%s.report.json", resolved_report_dir, base);
            if (!txt_path) txt_path = dir_txt;
            if (!json_path) json_path = dir_json;
            }
        }
    }
    if (output_path) {
        size_t output_len = strlen(output_path);
        if (output_len >= 5 && strcmp(output_path + output_len - 5, ".json") == 0) {
            if (json_path) fprintf(stderr, "Warning: --output JSON path overridden by --json-out\n");
            json_path = output_path;
        } else {
            if (txt_path) fprintf(stderr, "Warning: --output text path overridden by --txt\n");
            txt_path = output_path;
        }
    }
    if (txt_path) {
        analysis_result_t full = res;
        full.show_all_findings = 1;
        full.display_sections = REPORT_SECTION_ALL;
        if (report_human(&full, txt_path) != 0)
            fprintf(stderr, "[!] Failed to write text report: %s\n", txt_path);
        else
            fprintf(stderr, "[*] Wrote text report: %s\n", txt_path);
    }
    if (json_path) {
        if (report_json(&res, json_path) != 0)
            fprintf(stderr, "[!] Failed to write JSON report: %s\n", json_path);
        else
            fprintf(stderr, "[*] Wrote JSON report: %s\n", json_path);
    }

    entropy_map_free(&emap);
    free(elfs); free(secrets); free(components); free(cves); free(hdrs);
    unmap_file(&mf);
    return 0;
}

static int cmd_test(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return run_all_tests();
}

static int cmd_extract(int argc, char **argv) {
    const char *input_file = NULL;
    const char *outdir = NULL;
    int recursive_mode = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-r") == 0) {
            recursive_mode = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            outdir = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: automata extract <file> [-o DIR] [-r]\n");
            return 0;
        } else if (argv[i][0] != '-') {
            input_file = argv[i];
        } else {
            fprintf(stderr, "Unknown extract option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!input_file) {
        fprintf(stderr, "Error: no input file specified for extract.\n");
        return 2;
    }

    mapped_file_t mf;
    if (map_file(input_file, &mf) != 0) {
        fprintf(stderr, "Error: failed to open '%s'\n", input_file);
        return 1;
    }

    finding_t findings[4096];
    size_t num_findings = 0;
    identify_scan(mf.data, mf.size, findings, 4096, &num_findings);

    char default_outdir[512];
    if (!outdir) {
        snprintf(default_outdir, sizeof(default_outdir), "%s.extracted", input_file);
        outdir = default_outdir;
    }

    extract_result_t extractions[256];
    size_t num_extractions = 0;
    extract_all(mf.data, mf.size, outdir, extractions, 256, &num_extractions);

    printf("Extracted %zu regions to %s\n", num_extractions, outdir);
    for (size_t i = 0; i < num_extractions; i++) {
        printf("  [0x%08zx] %-16s -> ", extractions[i].offset, extractions[i].type);
        report_print_safe(stdout, extractions[i].path);
        if (extractions[i].decompressed > 0) printf(" (%zu bytes)\n", extractions[i].decompressed);
        else printf(" (%zu bytes of image unpacked)\n", extractions[i].compressed);
    }

    if (recursive_mode) {
        /* unpack-only walk: no analysis, just open archives found inside the extracted files */
        tree_limits_t lim;
        tree_limits_default(&lim);
        lim.analyze = 0;
        lim.recursive = 1;
        tree_results_t tr;
        memset(&tr, 0, sizeof(tr));
        for (size_t i = 0; i < num_extractions; i++) tree_scan(outdir, extractions[i].path, &lim, &tr);
        printf("Recursive: unpacked %zu nested archives (%zu files visited)%s\n", tr.nested_extractions, tr.files_scanned,
               tr.truncated ? " - limits reached, output incomplete" : "");
    }

    unmap_file(&mf);
    return 0;
}

static int cmd_info(int argc, char **argv) {
    const char *input_file = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: automata info <file>\n");
            return 0;
        } else if (argv[i][0] != '-') {
            input_file = argv[i];
        } else {
            fprintf(stderr, "Unknown info option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!input_file) {
        fprintf(stderr, "Error: no input file specified for info.\n");
        return 2;
    }

    mapped_file_t mf;
    if (map_file(input_file, &mf) != 0) {
        fprintf(stderr, "Error: failed to open '%s'\n", input_file);
        return 1;
    }

    uint8_t sha[32];
    sha256_hash(mf.data, mf.size, sha);

    double ent = entropy_calculate(mf.data, mf.size);

    finding_t findings[4096];
    size_t num_findings = 0;
    identify_scan(mf.data, mf.size, findings, 4096, &num_findings);

    printf("File:            %s\n", input_file);
    printf("Size:            %zu bytes\n", mf.size);
    printf("SHA-256:         ");
    for (int i = 0; i < 32; i++) printf("%02x", sha[i]);
    printf("\n");
    printf("Entropy:         %.4f\n", ent);
    printf("Signatures:      %zu\n", num_findings);

    unmap_file(&mf);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_banner();
        print_usage(argv[0]);
        return 2;
    }

    const char *subcmd = argv[1];

    if (strcmp(subcmd, "test") == 0) {
        return cmd_test(argc - 1, argv + 1);
    } else if (strcmp(subcmd, "extract") == 0) {
        return cmd_extract(argc - 1, argv + 1);
    } else if (strcmp(subcmd, "info") == 0) {
        return cmd_info(argc - 1, argv + 1);
    } else if (strcmp(subcmd, "version") == 0 || strcmp(subcmd, "--version") == 0) {
        printf("automata v%s\n", AUTOMATA_VERSION);
        return 0;
    } else if (strcmp(subcmd, "help") == 0 || strcmp(subcmd, "--help") == 0 || strcmp(subcmd, "-h") == 0) {
        print_banner();
        print_usage(argv[0]);
        return 0;
    } else if (strcmp(subcmd, "-h") == 0 || strcmp(subcmd, "--help") == 0) {
        print_banner();
        print_usage(argv[0]);
        return 0;
    } else if (strcmp(subcmd, "scan") == 0) {
        fprintf(stderr, "The 'scan' subcommand was removed. Use: automata <firmware> [options]\n");
        return 2;
    } else {
        /* The primary interface is `automata <firmware> [options]`. */
        return cmd_firmware(argc, argv);
    }
}
