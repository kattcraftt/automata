/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#define _GNU_SOURCE
#include "automata/report.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define SCHEMA_VERSION "1.2"

static void js(FILE *f, const char *s) { report_json_string(f, s); }
static void js_or_null(FILE *f, const char *s) { if (s && *s) js(f, s); else fputs("null", f); }

static void lower_copy(char *dst, size_t n, const char *src) {
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++) dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

static const char *base_name(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

static int sev_index(const char *s) {
    if (!strcmp(s, "critical")) return 4;
    if (!strcmp(s, "high")) return 3;
    if (!strcmp(s, "medium")) return 2;
    if (!strcmp(s, "low")) return 1;
    return 0;
}

typedef struct {
    FILE *f;
    size_t total;
    size_t sev[5];
    size_t cat[8];     /* per-prefix id counters */
} fctx_t;

enum { C_INTEG, C_CRED, C_CERT, C_BIN, C_HARD, C_VULN, C_EXT };
static const char *const prefix_of[] = { "INTEG", "CRED", "CERT", "BIN", "HARD", "VULN", "EXT" };
static const char *const category_of[] = { "integrity", "credentials", "certificates", "binary_behavior", "hardening", "vulnerability", "extraction" };

/* Opens a finding object and writes the common fields; the caller adds "evidence" and calls fend(). */
static void fbegin(fctx_t *c, int cat, const char *type, const char *severity, double confidence, const char *title, const char *desc,
                   const char *analyzer, const char *file, long long file_off, long long image_off,
                   const char *related_component, const char *related_cve) {
    FILE *f = c->f;
    if (c->total > 0) fputs(",\n", f);
    c->total++;
    c->cat[cat]++;
    c->sev[sev_index(severity)]++;
    fprintf(f, "    { \"id\": \"%s-%04zu\", \"category\": \"%s\", \"type\": ", prefix_of[cat], c->cat[cat], category_of[cat]);
    js(f, type);
    fprintf(f, ", \"severity\": \"%s\", \"confidence\": %.2f, \"title\": ", severity, confidence);
    js(f, title);
    fputs(", \"description\": ", f);
    js(f, desc);
    fputs(", \"analyzer\": ", f);
    js(f, analyzer);
    fputs(", \"file\": ", f);
    js_or_null(f, file);
    if (file_off >= 0) fprintf(f, ", \"file_offset\": %lld", file_off); else fputs(", \"file_offset\": null", f);
    if (image_off >= 0) fprintf(f, ", \"image_offset\": %lld", image_off); else fputs(", \"image_offset\": null", f);
    fputs(", \"verification_status\": \"unverified\", \"related_component\": ", f);
    js_or_null(f, related_component);
    fputs(", \"related_cve\": ", f);
    js_or_null(f, related_cve);
}

static void fend(fctx_t *c) { fputs(" }", c->f); }

static const char *credential_note(secret_type_t t) {
    switch (t) {
        case PASSWORD_HASH: return "An embedded password hash. Its presence does not show that the password is known or that the account is reachable; weak algorithms can be cracked offline.";
        case DEFAULT_CREDENTIAL: return "A well-known default credential value is configured.";
        case PLACEHOLDER_CREDENTIAL: return "A template value rather than an exposed credential; recorded for completeness.";
        case EMPTY_PASSWORD: return "The account has an empty password field, which permits login without a password if the account is usable.";
        case PASSWORD: return "A plaintext password-like value is assigned in a file. Confirm it is a real credential before treating it as exposed.";
        case PRIVATE_KEY:
        case SSH_KEY: return "Key material embedded in the firmware image: anyone holding the image has it, and if the key is shared across devices it affects all of them.";
        default: return "A token or key assignment found in the image.";
    }
}

static int is_finding_exec(const elf_info_t *e) {
    return e->kind == ELF_KIND_EXEC || e->kind == ELF_KIND_PIE;
}

int report_json(const analysis_result_t *r, const char *out_path) {
    FILE *f = stdout;
    if (out_path) {
        f = fopen(out_path, "w");
        if (!f) { fprintf(stderr, "Error: cannot write %s\n", out_path); return -1; }
    }

    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", r->sha256[i]);

    fputs("{\n", f);
    fprintf(f, "  \"schema_version\": \"%s\",\n", SCHEMA_VERSION);
    fprintf(f, "  \"engine\": { \"name\": \"automata\", \"version\": ");
    js(f, r->engine_version ? r->engine_version : "unknown");
    fputs(" },\n  \"dataset\": { \"name\": ", f);
    js(f, r->dataset_version ? r->dataset_version : "none");
    fprintf(f, ", \"records\": %zu },\n", r->dataset_records);
    fputs("  \"input\": { \"filename\": ", f);
    js(f, r->filename);
    fprintf(f, ", \"size\": %zu, \"sha256\": \"%s\", \"overall_entropy\": %.4f, \"strings\": %zu },\n", r->file_size, hex, r->overall_entropy, r->num_strings);
    fprintf(f, "  \"run\": { \"analysis_time_secs\": %.3f },\n", r->analysis_time_secs);

    /* image headers */
    fputs("  \"image_headers\": [\n", f);
    for (size_t i = 0; i < r->num_headers; i++) {
        const fwhdr_t *h = &r->headers[i];
        fprintf(f, "    { \"offset\": %zu, \"format\": ", h->offset);
        js(f, h->format);
        fputs(", \"summary\": ", f);
        js(f, h->summary);
        fprintf(f, ", \"length\": %zu, \"integrity\": %d, \"checks\": ", h->length, h->integrity);
        js(f, h->checks);
        fputs(", \"partitions\": [", f);
        for (size_t k = 0; k < h->num_parts; k++) {
            fprintf(f, "%s{ \"name\": ", k ? ", " : "");
            js(f, h->part_name[k]);
            fprintf(f, ", \"offset\": %zu, \"length\": %zu }", h->part_offset[k], h->part_length[k]);
        }
        fprintf(f, "] }%s\n", (i + 1 < r->num_headers) ? "," : "");
    }
    fputs("  ],\n", f);

    /* raw signature hits */
    fputs("  \"signatures\": [\n", f);
    for (size_t i = 0; i < r->num_findings; i++) {
        fprintf(f, "    { \"offset\": %zu, \"label\": ", r->findings[i].offset);
        js(f, r->findings[i].label);
        fprintf(f, ", \"confidence\": %.2f, \"length\": %zu }%s\n", r->findings[i].confidence, r->findings[i].length,
                (i + 1 < r->num_findings) ? "," : "");
    }
    fputs("  ],\n", f);

    /* extraction */
    fprintf(f, "  \"extraction\": {\n    \"ran\": %s,\n", r->extraction_ran ? "true" : "false");
    fprintf(f, "    \"tree\": { \"files_scanned\": %zu, \"files_skipped\": %zu, \"nested_extractions\": %zu, \"truncated\": %s },\n",
            r->tree_files_scanned, r->tree_files_skipped, r->nested_extractions, r->tree_truncated ? "true" : "false");
    fputs("    \"extractions\": [\n", f);
    for (size_t i = 0; i < r->num_extractions; i++) {
        fprintf(f, "      { \"offset\": %zu, \"type\": ", r->extractions[i].offset);
        js(f, r->extractions[i].type);
        fputs(", \"path\": ", f);
        js(f, r->extractions[i].path);
        fprintf(f, ", \"compressed\": %zu, \"decompressed\": %zu }%s\n", r->extractions[i].compressed, r->extractions[i].decompressed,
                (i + 1 < r->num_extractions) ? "," : "");
    }
    fputs("    ],\n    \"notes\": [\n", f);
    for (size_t i = 0; i < r->num_notes; i++) {
        fprintf(f, "      { \"offset\": %zu, \"type\": ", r->notes[i].offset);
        js(f, r->notes[i].type);
        fputs(", \"note\": ", f);
        js(f, r->notes[i].note);
        fprintf(f, " }%s\n", (i + 1 < r->num_notes) ? "," : "");
    }
    fputs("    ]\n  },\n", f);

    /* ELFs */
    fputs("  \"elfs\": [\n", f);
    for (size_t i = 0; i < r->num_elfs; i++) {
        const elf_info_t *e = &r->elfs[i];
        fputs("    { \"path\": ", f);
        js(f, e->path);
        fprintf(f, ", \"kind\": \"%s\", \"architecture\": \"%s\", \"ei_class\": %u, \"ei_data\": %u, \"pie\": \"%s\", \"nx\": \"%s\", \"relro\": \"%s\", \"stripped\": %s",
                elf_kind_string(e), elf_arch_string(e->e_machine), e->ei_class, e->ei_data, elf_pie_string(e), elf_nx_string(e), elf_relro_string(e),
                e->is_stripped ? "true" : "false");
        fprintf(f, ", \"caps\": %u, \"risk\": \"%s\", \"risk_note\": ", e->caps, elf_risk_string(e->risk));
        js(f, e->risk_note);
        fputs(", \"imports\": ", f);
        js(f, e->imports);
        fputs(", \"sha256\": ", f);
        js_or_null(f, e->sha256);
        if (e->file_size) fprintf(f, ", \"size\": %zu", e->file_size); else fputs(", \"size\": null", f);
        fputs(", \"startup_reference\": ", f);
        js_or_null(f, e->startup_ref);
        fputs(", \"package\": ", f);
        js_or_null(f, e->pkg_ref);
        fprintf(f, " }%s\n", (i + 1 < r->num_elfs) ? "," : "");
    }
    fputs("  ],\n", f);

    /* raw secret matches (no surrounding context: it could contain the secret itself) */
    fputs("  \"secrets\": [\n", f);
    for (size_t i = 0; i < r->num_secrets; i++) {
        const secret_finding_t *s = &r->secrets[i];
        char sev[16];
        lower_copy(sev, sizeof(sev), secret_severity_string(s->severity));
        fputs("    { \"type\": ", f);
        js(f, secret_type_string(s->type));
        fprintf(f, ", \"severity\": \"%s\", \"confidence\": %.2f, \"description\": ", sev, s->confidence);
        js(f, s->description);
        fputs(", \"evidence\": ", f);
        js(f, s->evidence);
        fprintf(f, ", \"fingerprint\": \"%016llx\", \"file\": ", (unsigned long long)s->fingerprint);
        js_or_null(f, s->source);
        if (s->source[0]) fprintf(f, ", \"file_offset\": %zu, \"image_offset\": null", s->offset);
        else fprintf(f, ", \"file_offset\": null, \"image_offset\": %zu", s->offset);
        fprintf(f, ", \"verification_status\": \"unverified\" }%s\n", (i + 1 < r->num_secrets) ? "," : "");
    }
    fputs("  ],\n", f);

    /* SBOM */
    fputs("  \"components\": [\n", f);
    for (size_t i = 0; i < r->num_components; i++) {
        fputs("    { \"name\": ", f);
        js(f, r->components[i].name);
        fputs(", \"version\": ", f);
        js(f, r->components[i].version);
        fputs(", \"source\": ", f);
        js(f, r->components[i].source);
        fputs(", \"ecosystem\": ", f);
        js(f, r->components[i].ecosystem);
        fputs(", \"location\": ", f);
        js_or_null(f, r->components[i].location);
        fprintf(f, " }%s\n", (i + 1 < r->num_components) ? "," : "");
    }
    fputs("  ],\n", f);

    /* CVE matches */
    fputs("  \"cves\": [\n", f);
    size_t n_matched = 0, n_cond = 0, n_possible = 0;
    for (size_t i = 0; i < r->num_cves; i++) {
        const cve_entry_t *c = &r->cves[i];
        char sev[16];
        lower_copy(sev, sizeof(sev), c->severity);
        if (strcmp(c->match, "VERSION_RANGE_MATCH") == 0 ||
            strcmp(c->match, "NVD_CPE_RANGE_MATCH") == 0 ||
            strcmp(c->match, "NVD_CPE_EXACT_MATCH") == 0) n_matched++;
        else if (strcmp(c->match, "CONDITIONAL_MATCH") == 0) n_cond++;
        else n_possible++;
        fputs("    { \"cve_id\": ", f);
        js(f, c->cve_id);
        fprintf(f, ", \"severity\": \"%s\", \"component\": ", sev);
        js(f, c->component);
        fputs(", \"matched_version\": ", f);
        js(f, c->matched_version);
        fputs(", \"matched_source\": ", f);
        js(f, c->matched_source);
        fputs(", \"matched_location\": ", f);
        js_or_null(f, c->matched_location);
        fputs(", \"match\": ", f);
        js(f, c->match);
        fputs(", \"patch_status\": \"unknown\", \"source\": ", f);
        js(f, c->source);
        fputs(", \"source_url\": ", f);
        js_or_null(f, c->source_url);
        fputs(", \"ecosystem\": ", f);
        js(f, c->ecosystem);
        fputs(", \"range_type\": ", f);
        js(f, c->range_type);
        fputs(", \"cvss_vector\": ", f);
        js_or_null(f, c->cvss_vector);
        fputs(", \"description\": ", f);
        js(f, c->description);
        fputs(", \"condition\": ", f);
        js_or_null(f, c->condition);
        fputs(", \"introduced\": ", f);
        js_or_null(f, c->introduced_version);
        fputs(", \"affected\": ", f);
        js_or_null(f, c->affected_version);
        fputs(", \"last_affected\": ", f);
        js_or_null(f, c->affected_version);
        fputs(", \"fixed\": ", f);
        js_or_null(f, c->fixed_version);
        fputs(", \"range_start\": ", f);
        js_or_null(f, c->range_start);
        fprintf(f, ", \"range_start_inclusive\": %s", c->range_start_inclusive ? "true" : "false");
        fputs(", \"range_end\": ", f);
        js_or_null(f, c->range_end);
        fprintf(f, ", \"range_end_inclusive\": %s", c->range_end_inclusive ? "true" : "false");
        fprintf(f, " }%s\n", (i + 1 < r->num_cves) ? "," : "");
    }
    fputs("  ],\n", f);

    /* ── unified findings ── */
    fctx_t fc;
    memset(&fc, 0, sizeof(fc));
    fc.f = f;
    fputs("  \"findings\": [\n", f);

    for (size_t i = 0; i < r->num_headers; i++) {                       /* integrity */
        const fwhdr_t *h = &r->headers[i];
        if (h->integrity != 0) continue;
        char title[96];
        snprintf(title, sizeof(title), "%s integrity check failed", h->format);
        fbegin(&fc, C_INTEG, "image_integrity_mismatch", "medium", 0.95, title,
               "A checksum or length recorded in the image header does not match the data. The file may be corrupt, truncated (for example a bad flash dump) or modified.",
               "image_headers", NULL, -1, (long long)h->offset, NULL, NULL);
        fputs(", \"evidence\": { \"format\": ", f); js(f, h->format);
        fputs(", \"checks\": ", f); js(f, h->checks);
        fputs(", \"summary\": ", f); js(f, h->summary);
        fputs(" }", f);
        fend(&fc);
    }

    {                                                                    /* credentials, one finding per unique value */
        size_t ns = r->num_secrets;
        char *seen = calloc(ns + 1, 1);
        for (size_t i = 0; seen && i < ns; i++) {
            const secret_finding_t *s = &r->secrets[i];
            if (s->type == CERTIFICATE || seen[i]) continue;
            size_t occ = 0;
            for (size_t j = i; j < ns; j++)
                if (!seen[j] && report_same_secret(s, &r->secrets[j])) { seen[j] = 1; occ++; }
            char type[40], sev[16];
            lower_copy(type, sizeof(type), secret_type_string(s->type));
            lower_copy(sev, sizeof(sev), secret_severity_string(s->severity));
            fbegin(&fc, C_CRED, type, sev, s->confidence, s->description, credential_note(s->type), "secrets",
                   s->source, s->source[0] ? (long long)s->offset : -1, s->source[0] ? -1 : (long long)s->offset, NULL, NULL);
            fputs(", \"evidence\": { \"detail\": ", f); js(f, s->evidence);
            fprintf(f, ", \"fingerprint\": \"%016llx\", \"occurrences\": %zu, \"locations\": [", (unsigned long long)s->fingerprint, occ);
            size_t shown = 0;
            for (size_t j = i; j < ns && shown < 50; j++) {
                if (!report_same_secret(s, &r->secrets[j])) continue;
                fprintf(f, "%s{ \"file\": ", shown ? ", " : "");
                js_or_null(f, r->secrets[j].source);
                fprintf(f, ", \"offset\": %zu }", r->secrets[j].offset);
                shown++;
            }
            fputs("] }", f);
            fend(&fc);
        }
        for (size_t i = 0; seen && i < ns; i++) {                       /* certificates: informational, one per file */
            const secret_finding_t *s = &r->secrets[i];
            if (s->type != CERTIFICATE || seen[i]) continue;
            size_t cnt = 0;
            for (size_t j = i; j < ns; j++)
                if (!seen[j] && r->secrets[j].type == CERTIFICATE && strcmp(r->secrets[j].source, s->source) == 0) { seen[j] = 1; cnt++; }
            char title[64];
            snprintf(title, sizeof(title), "%zu embedded X.509 certificate%s", cnt, cnt == 1 ? "" : "s");
            fbegin(&fc, C_CERT, "x509_certificate", "info", 0.9, title,
                   "Public certificates are not secrets; they are listed so trust anchors shipped in the image can be reviewed.",
                   "secrets", s->source, s->source[0] ? (long long)s->offset : -1, s->source[0] ? -1 : (long long)s->offset, NULL, NULL);
            fprintf(f, ", \"evidence\": { \"count\": %zu }", cnt);
            fend(&fc);
        }
        free(seen);
    }

    for (int level = 3; level >= 1; level--) {                           /* binary behaviour */
        for (size_t i = 0; i < r->num_elfs; i++) {
            const elf_info_t *e = &r->elfs[i];
            if (e->risk != level || !is_finding_exec(e)) continue;
            const char *type = "uses_shell_command_strings";
            if (level == 3) type = "suspected_bind_shell";
            else if (strstr(e->risk_note, "remote access service")) type = "remote_access_service";
            else if (strstr(e->risk_note, "command-injection")) type = "network_service_runs_shell_commands";
            else if (strstr(e->risk_note, "start a shell")) type = "network_service_can_start_shell";
            else if (strstr(e->risk_note, "unbounded")) type = "network_service_unsafe_string_functions";
            char title[520];
            snprintf(title, sizeof(title), "%s: %s", base_name(e->path), e->risk_note);
            const char *sev = level == 3 ? "high" : (level == 2 ? "medium" : "low");
            double conf = level == 3 ? 0.5 : (level == 2 ? 0.6 : 0.5);
            fbegin(&fc, C_BIN, type, sev, conf, title,
                   "Derived from imported functions and strings only: call sites and data flow were not analysed, so this indicates capability, not proof of malicious behaviour.",
                   "binary_review", e->path, 0, -1, NULL, NULL);
            fputs(", \"evidence\": { \"imports\": ", f); js(f, e->imports);
            fputs(", \"sha256\": ", f); js_or_null(f, e->sha256);
            if (e->file_size) fprintf(f, ", \"size\": %zu", e->file_size); else fputs(", \"size\": null", f);
            fprintf(f, ", \"architecture\": \"%s\", \"stripped\": %s", elf_arch_string(e->e_machine), e->is_stripped ? "true" : "false");
            fputs(", \"startup_reference\": ", f); js_or_null(f, e->startup_ref);
            fputs(", \"package\": ", f); js_or_null(f, e->pkg_ref);
            fputs(" }", f);
            fend(&fc);
        }
    }

    for (size_t i = 0; i < r->num_elfs; i++) {                           /* hardening: observed properties, not vulnerabilities */
        const elf_info_t *e = &r->elfs[i];
        if (e->kind == ELF_KIND_RELOCATABLE || e->kind == ELF_KIND_CORE || e->kind == ELF_KIND_UNKNOWN) continue;
        if (!(e->has_gnu_stack && !e->has_nx)) continue;
        char title[300];
        snprintf(title, sizeof(title), "%.250s has an executable stack", base_name(e->path));
        fbegin(&fc, C_HARD, "stack_executable", "low", 0.9, title,
               "The PT_GNU_STACK segment requests an executable stack, which removes a common exploit mitigation. This is an observed property; exploitability depends on the program.",
               "elf", e->path, 0, -1, NULL, NULL);
        fputs(", \"evidence\": { \"gnu_stack\": \"RWE\", \"kind\": ", f); js(f, elf_kind_string(e));
        fputs(" }", f);
        fend(&fc);
    }

    for (size_t i = 0; i < r->num_cves; i++) {                           /* vulnerability correlation candidates */
        const cve_entry_t *c = &r->cves[i];
        char sev[16], title[300], desc[900];
        lower_copy(sev, sizeof(sev), c->severity);
        snprintf(title, sizeof(title), "%s: %s %s", c->cve_id, c->component, c->matched_version);
        snprintf(desc, sizeof(desc), "%s.%s%s Matched on version range only; vendor patches and backports are not considered.",
                 c->description, c->condition[0] ? " Requires: " : "", c->condition);
        double conf = (strcmp(c->match, "VERSION_RANGE_MATCH") == 0 ||
                       strcmp(c->match, "NVD_CPE_RANGE_MATCH") == 0 ||
                       strcmp(c->match, "NVD_CPE_EXACT_MATCH") == 0) ? 0.55 : (strcmp(c->match, "CONDITIONAL_MATCH") == 0 ? 0.4 : 0.3);
        const char *finding_severity = (!strcmp(sev, "critical") || !strcmp(sev, "high") ||
                                        !strcmp(sev, "medium") || !strcmp(sev, "low")) ? sev : "info";
        char comp[200];
        snprintf(comp, sizeof(comp), "%.120s %.70s", c->component, c->matched_version);
        fbegin(&fc, C_VULN, "cve_version_match", finding_severity, conf, title, desc, "cve", c->matched_location, -1, -1, comp, c->cve_id);
        fputs(", \"evidence\": { \"match_state\": ", f); js(f, c->match);
        fputs(", \"component_source\": ", f); js(f, c->matched_source);
        fputs(", \"introduced\": ", f); js_or_null(f, c->introduced_version);
        fputs(", \"affected\": ", f); js_or_null(f, c->affected_version);
        fputs(", \"fixed\": ", f); js_or_null(f, c->fixed_version);
        fputs(", \"condition\": ", f); js_or_null(f, c->condition);
        fputs(", \"patch_status\": \"unknown\", \"dataset\": ", f); js(f, r->dataset_version ? r->dataset_version : "none");
        fputs(" }", f);
        fend(&fc);
    }

    for (size_t i = 0; i < r->num_notes; i++) {                          /* detected but not unpacked */
        char title[96];
        snprintf(title, sizeof(title), "%s at 0x%zx was not unpacked", r->notes[i].type, r->notes[i].offset);
        fbegin(&fc, C_EXT, "extraction_incomplete", "info", 1.0, title, r->notes[i].note, "extract", NULL, -1, (long long)r->notes[i].offset, NULL, NULL);
        fputs(", \"evidence\": { \"container\": ", f); js(f, r->notes[i].type);
        fputs(" }", f);
        fend(&fc);
    }
    fputs("\n  ],\n", f);

    /* ── summary ── */
    size_t n_exec = 0, n_pie = 0, n_shared = 0, n_rel = 0, nx_off = 0, nonpie = 0, rn = 0, rp = 0, rf = 0;
    for (size_t i = 0; i < r->num_elfs; i++) {
        const elf_info_t *e = &r->elfs[i];
        if (e->kind == ELF_KIND_EXEC) { n_exec++; nonpie++; }
        else if (e->kind == ELF_KIND_PIE) n_pie++;
        else if (e->kind == ELF_KIND_SHARED) n_shared++;
        else if (e->kind == ELF_KIND_RELOCATABLE) n_rel++;
        if (e->kind == ELF_KIND_EXEC || e->kind == ELF_KIND_PIE || e->kind == ELF_KIND_SHARED) {
            if (e->has_gnu_stack && !e->has_nx) nx_off++;
            const char *rs = elf_relro_string(e);
            if (!strcmp(rs, "Full")) rf++; else if (!strcmp(rs, "Partial")) rp++; else rn++;
        }
    }
    size_t cred_unique = 0, cred_occ = 0, certs = 0;
    {
        char *seen = calloc(r->num_secrets + 1, 1);
        for (size_t i = 0; seen && i < r->num_secrets; i++) {
            if (r->secrets[i].type == CERTIFICATE) { certs++; continue; }
            cred_occ++;
            if (seen[i]) continue;
            cred_unique++;
            for (size_t j = i; j < r->num_secrets; j++) if (!seen[j] && report_same_secret(&r->secrets[i], &r->secrets[j])) seen[j] = 1;
        }
        free(seen);
    }
    fputs("  \"summary\": {\n", f);
    fprintf(f, "    \"signatures\": %zu, \"image_headers\": %zu, \"extractions\": %zu, \"extraction_notes\": %zu, \"files_scanned\": %zu,\n",
            r->num_findings, r->num_headers, r->num_extractions, r->num_notes, r->tree_files_scanned);
    fprintf(f, "    \"elfs\": { \"total\": %zu, \"executables\": %zu, \"pie_executables\": %zu, \"shared_objects\": %zu, \"relocatable\": %zu, \"stack_executable\": %zu, \"non_pie_executables\": %zu, \"relro_none\": %zu, \"relro_partial\": %zu, \"relro_full\": %zu },\n",
            r->num_elfs, n_exec, n_pie, n_shared, n_rel, nx_off, nonpie, rn, rp, rf);
    fprintf(f, "    \"credentials\": { \"unique\": %zu, \"occurrences\": %zu }, \"certificates\": %zu, \"components\": %zu,\n", cred_unique, cred_occ, certs, r->num_components);
    fprintf(f, "    \"cves\": { \"total\": %zu, \"matched_candidates\": %zu, \"conditional\": %zu, \"possible\": %zu },\n", r->num_cves, n_matched, n_cond, n_possible);
    fprintf(f, "    \"findings\": { \"total\": %zu, \"critical\": %zu, \"high\": %zu, \"medium\": %zu, \"low\": %zu, \"info\": %zu }\n  },\n",
            fc.total, fc.sev[4], fc.sev[3], fc.sev[2], fc.sev[1], fc.sev[0]);

    /* ── limitations ── */
    fputs("  \"limitations\": [\n", f);
    fputs("    \"CVE candidates use local OSV package records and NVD CPE applicability records. OSV matching requires a known package ecosystem; NVD matching requires an explicit package-to-CPE mapping and a supported simple applicability statement. Vendor patches, backports, build options and reachability are not verified; unsupported range semantics and complex NVD Boolean configurations are skipped.\",\n", f);
    fputs("    \"Binary review is based on imported functions and strings; call sites and data flow are not analysed.\",\n", f);
    fputs("    \"Entropy is reported per window and does not by itself prove encryption or compression.\"", f);
    if (!r->extraction_ran) fputs(",\n    \"Extraction was not run, so filesystem contents were not analysed (use -e or -r).\"", f);
    if (r->tree_truncated) fputs(",\n    \"A scan limit was reached, so results from extracted files are incomplete.\"", f);
    if (r->num_notes > 0) fputs(",\n    \"Some detected containers could not be unpacked; see extraction.notes.\"", f);
    fputs("\n  ]\n}\n", f);

    if (f != stdout && fclose(f) != 0) return -1;
    return 0;
}
