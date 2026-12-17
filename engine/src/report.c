/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "automata/identify.h"
#include "automata/extract.h"
#include "automata/secrets.h"
#include "automata/elf.h"
#include "automata/report.h"

void report_print_safe(FILE *f, const char *s) {
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        fputc((c < 0x20 || c == 0x7f) ? '?' : c, f);
    }
}

static size_t valid_utf8_sequence(const unsigned char *s, size_t remaining) {
    unsigned char a = s[0], b, c, d;
    if (a >= 0xC2 && a <= 0xDF) {
        if (remaining < 2) return 0;
        b = s[1];
        return b >= 0x80 && b <= 0xBF ? 2 : 0;
    }
    if (a >= 0xE0 && a <= 0xEF) {
        if (remaining < 3) return 0;
        b = s[1]; c = s[2];
        if (c < 0x80 || c > 0xBF) return 0;
        if (a == 0xE0) return b >= 0xA0 && b <= 0xBF ? 3 : 0;
        if (a == 0xED) return b >= 0x80 && b <= 0x9F ? 3 : 0;
        return b >= 0x80 && b <= 0xBF ? 3 : 0;
    }
    if (a >= 0xF0 && a <= 0xF4) {
        if (remaining < 4) return 0;
        b = s[1]; c = s[2]; d = s[3];
        if (c < 0x80 || c > 0xBF || d < 0x80 || d > 0xBF) return 0;
        if (a == 0xF0) return b >= 0x90 && b <= 0xBF ? 4 : 0;
        if (a == 0xF4) return b >= 0x80 && b <= 0x8F ? 4 : 0;
        return b >= 0x80 && b <= 0xBF ? 4 : 0;
    }
    return 0;
}

void report_json_string(FILE *f, const char *s) {
    fputc('"', f);
    size_t length = s ? strlen(s) : 0;
    for (size_t i = 0; i < length;) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  fputs("\\\"", f); i++; break;
            case '\\': fputs("\\\\", f); i++; break;
            case '\n': fputs("\\n", f); i++; break;
            case '\r': fputs("\\r", f); i++; break;
            case '\t': fputs("\\t", f); i++; break;
            default:
                if (c < 0x20 || c == 0x7f) {
                    fprintf(f, "\\u%04x", c);
                    i++;
                } else if (c < 0x80) {
                    fputc(c, f);
                    i++;
                } else {
                    size_t n = valid_utf8_sequence((const unsigned char *)s + i, length - i);
                    if (n) {
                        fwrite(s + i, 1, n, f);
                        i += n;
                    } else {
                        fputs("\\ufffd", f);
                        i++;
                    }
                }
        }
    }
    fputc('"', f);
}

int report_human(const analysis_result_t *result, const char *out_path) {
    unsigned int display_sections = result->display_sections;
    if (display_sections == 0 && out_path) display_sections = REPORT_SECTION_ALL;
    FILE *f = stdout;
    if (out_path) {
        f = fopen(out_path, "w");
        if (!f) return -1;
    }

    fprintf(f, "Analysis Report: %s\n", result->filename);
    fprintf(f, "Size: %zu bytes\n", result->file_size);
    
    fprintf(f, "SHA256: ");
    for (size_t i = 0; i < 32; i++) {
        fprintf(f, "%02x", result->sha256[i]);
    }
    fprintf(f, "\n");
    
    fprintf(f, "Entropy: %.4f\n", result->overall_entropy);
    fprintf(f, "Time: %.2fs\n", result->analysis_time_secs);
    fprintf(f, "Strings: %zu\n", result->num_strings);
    fprintf(f, "Signatures: %zu | ELFs: %zu | Secrets: %zu | Components: %zu | CVE candidates: %zu\n",
            result->num_findings, result->num_elfs, result->num_secrets,
            result->num_components, result->num_cves);
    if (result->extraction_ran)
        fprintf(f, "Extractions: %zu | Extracted files scanned: %zu\n", result->num_extractions, result->tree_files_scanned);
    fprintf(f, "\n");

    if (display_sections & REPORT_SECTION_HEADERS) {
    if (result->num_headers > 0) {
        fprintf(f, "--- Image headers (%zu) ---\n", result->num_headers);
        for (size_t i = 0; i < result->num_headers; i++) {
            const fwhdr_t *h = &result->headers[i];
            fprintf(f, "  0x%zx : %s, %s\n", h->offset, h->format, h->summary);
            if (h->checks[0])
                fprintf(f, "      %s%s\n", h->checks, h->integrity == 0 ? "   <-- integrity problem" : "");
            for (size_t k = 0; k < h->num_parts; k++)
                fprintf(f, "      %s @0x%zx (%zu bytes)\n", h->part_name[k], h->part_offset[k], h->part_length[k]);
        }
        fprintf(f, "\n");
    }

    }

    if (display_sections & REPORT_SECTION_SIGNATURES) {
    /* Findings: hide low confidence, fold what lies inside a validated container
     * (e.g. the ~60 XZ blocks of a SquashFS), and group long runs of the same type. */
    size_t nf = result->num_findings;
    size_t *vis = malloc((nf + 1) * sizeof(size_t));
    size_t *inside = calloc(nf + 1, sizeof(size_t));
    size_t nvis = 0, hidden = 0;
    if (vis && inside) {
        size_t cover_end = 0, cover_vis = (size_t)-1;
        for (size_t i = 0; i < nf; i++) {
            const finding_t *fd = &result->findings[i];
            if (!result->show_all_findings && fd->confidence < IDENTIFY_MIN_CONFIDENCE) { hidden++; continue; }
            if (!result->show_all_findings && cover_vis != (size_t)-1 && fd->offset < cover_end) { inside[cover_vis]++; continue; }
            vis[nvis] = i;
            if (fd->length > 0 && fd->confidence >= 0.9f) { cover_end = fd->offset + fd->length; cover_vis = nvis; }
            nvis++;
        }
    }
    fprintf(f, "--- Findings (%zu) ---\n", nvis);
    for (size_t a2 = 0; a2 < nvis; ) {
        const finding_t *fd = &result->findings[vis[a2]];
        size_t b2 = a2 + 1;
        if (!result->show_all_findings && fd->length == 0 && inside[a2] == 0) {
            while (b2 < nvis && result->findings[vis[b2]].type == fd->type && fd->type != SIG_UNKNOWN &&
                   result->findings[vis[b2]].length == 0 && inside[b2] == 0) b2++;
        }
        if (b2 - a2 >= 4) {
            fprintf(f, "  0x%zx .. 0x%zx : %s x%zu (conf: %.2f)\n", fd->offset, result->findings[vis[b2 - 1]].offset,
                    fd->label, b2 - a2, fd->confidence);
        } else {
            b2 = a2 + 1;
            fprintf(f, "  0x%zx : %s (conf: %.2f)", fd->offset, fd->label, fd->confidence);
            if (fd->length > 0) fprintf(f, " [%zu bytes]", fd->length);
            fprintf(f, "\n");
            if (inside[a2] > 0) fprintf(f, "    (%zu more findings inside this region hidden, use -v)\n", inside[a2]);
        }
        a2 = b2;
    }
    free(vis);
    free(inside);
    if (hidden > 0) fprintf(f, "  (%zu low-confidence findings hidden, use -v to show)\n", hidden);
    fprintf(f, "\n");

    }

    if (display_sections & REPORT_SECTION_EXTRACTIONS) {
    if (result->extraction_ran) {
        fprintf(f, "--- Extractions (%zu) ---\n", result->num_extractions);
        for (size_t i = 0; i < result->num_extractions; i++) {
            fprintf(f, "  0x%zx : %s -> ", result->extractions[i].offset, result->extractions[i].type);
            report_print_safe(f, result->extractions[i].path);
            if (result->extractions[i].decompressed > 0)
                fprintf(f, " (compressed: %zu, decompressed: %zu)\n", result->extractions[i].compressed, result->extractions[i].decompressed);
            else
                fprintf(f, " (%zu bytes of image unpacked)\n", result->extractions[i].compressed);
        }
        if (result->tree_files_scanned + result->tree_files_skipped > 0) {
            fprintf(f, "  Scanned %zu extracted files (%zu skipped, %zu nested archives unpacked)\n",
                    result->tree_files_scanned, result->tree_files_skipped, result->nested_extractions);
        }
        if (result->tree_truncated) {
            fprintf(f, "  WARNING: scan limits reached, extracted-tree results are incomplete\n");
        }
        for (size_t i = 0; i < result->num_notes; i++)
            fprintf(f, "  NOT UNPACKED 0x%zx : %s - %s\n", result->notes[i].offset, result->notes[i].type, result->notes[i].note);
    } else {
        fprintf(f, "--- Extractions: not run (use -e) ---\n");
    }
    fprintf(f, "\n");

    }

    if (display_sections & REPORT_SECTION_ELF) {
    fprintf(f, "--- ELFs (%zu) ---\n", result->num_elfs);
    {
        size_t n_exec = 0, n_pie = 0, n_shared = 0, n_rel = 0, nx_off = 0, nx_unknown = 0, pie_off = 0;
        size_t rel_none = 0, rel_partial = 0, rel_full = 0;
        for (size_t i = 0; i < result->num_elfs; i++) {
            const elf_info_t *e = &result->elfs[i];
            if (e->kind == ELF_KIND_EXEC) { n_exec++; pie_off++; }
            else if (e->kind == ELF_KIND_PIE) n_pie++;
            else if (e->kind == ELF_KIND_SHARED) n_shared++;
            else if (e->kind == ELF_KIND_RELOCATABLE) n_rel++;
            if (e->kind == ELF_KIND_EXEC || e->kind == ELF_KIND_PIE || e->kind == ELF_KIND_SHARED) {
                if (e->has_gnu_stack && !e->has_nx) nx_off++;
                else if (!e->has_gnu_stack) nx_unknown++;
                const char *rs = elf_relro_string(e);
                if (strcmp(rs, "Full") == 0) rel_full++; else if (strcmp(rs, "Partial") == 0) rel_partial++; else rel_none++;
            }
        }
        if (result->num_elfs > 0 && result->elfs[0].path[0]) {
            fprintf(f, "  Summary: %zu executables, %zu PIE executables, %zu shared objects, %zu relocatable objects\n", n_exec, n_pie, n_shared, n_rel);
            fprintf(f, "  Hardening: stack executable (NX off): %zu, NX unknown: %zu, non-PIE executables: %zu, RELRO none/partial/full: %zu/%zu/%zu\n",
                    nx_off, nx_unknown, pie_off, rel_none, rel_partial, rel_full);
            if (nx_off > 0) {
                fprintf(f, "  NX disabled:");
                size_t listed = 0;
                for (size_t i = 0; i < result->num_elfs && listed < 10; i++) {
                    const elf_info_t *e = &result->elfs[i];
                    if ((e->kind == ELF_KIND_EXEC || e->kind == ELF_KIND_PIE || e->kind == ELF_KIND_SHARED) && e->has_gnu_stack && !e->has_nx) {
                        fprintf(f, "%s ", listed ? "," : ""); report_print_safe(f, e->path); listed++;
                    }
                }
                if (nx_off > listed) fprintf(f, ", ... (%zu more)", nx_off - listed);
                fprintf(f, "\n");
            }
        }
        size_t skipped_rel = 0;
        for (size_t i = 0; i < result->num_elfs; i++) {
            const elf_info_t *e = &result->elfs[i];
            if (e->kind == ELF_KIND_RELOCATABLE && !result->show_all_findings) { skipped_rel++; continue; }
            if (e->path[0]) { fprintf(f, "  "); report_print_safe(f, e->path); fprintf(f, "\n  "); }
            fprintf(f, "  Type: %s, Arch: %s, Class: %d-bit, Endian: %s, PIE: %s, NX: %s, RELRO: %s, Stripped: %s\n",
                    elf_kind_string(e), elf_arch_string(e->e_machine),
                    e->ei_class == 2 ? 64 : 32,
                    e->ei_data == 2 ? "Big" : "Little",
                    elf_pie_string(e), elf_nx_string(e), elf_relro_string(e), e->is_stripped ? "yes" : "no");
        }
        if (skipped_rel > 0) fprintf(f, "  (%zu relocatable objects such as kernel modules not listed, use -v)\n", skipped_rel);
    }
    fprintf(f, "\n");

    }

    if (display_sections & REPORT_SECTION_BINARY_REVIEW) {
    /* Binary review: what the executables can do, judged from their imports */
    {
        size_t n_exec = 0, n_sys = 0, n_srv = 0, flagged = 0;
        for (size_t i = 0; i < result->num_elfs; i++) {
            const elf_info_t *e = &result->elfs[i];
            if (e->kind != ELF_KIND_EXEC && e->kind != ELF_KIND_PIE) continue;
            n_exec++;
            if (e->caps & ELFCAP_SYSTEM) n_sys++;
            if ((e->caps & ELFCAP_LISTEN) && (e->caps & ELFCAP_ACCEPT)) n_srv++;
            if (e->risk >= 2) flagged++;
        }
        if (flagged > 0 || n_sys > 0 || n_srv > 0) {
            fprintf(f, "--- Binary review (%zu flagged) ---\n", flagged);
            fprintf(f, "  %zu of %zu executables import system()/popen(); %zu listen for network connections\n", n_sys, n_exec, n_srv);
            size_t listed = 0;
            for (int level = 3; level >= 2; level--) {
                for (size_t i = 0; i < result->num_elfs; i++) {
                    const elf_info_t *e = &result->elfs[i];
                    if (e->risk != level) continue;
                    if (listed >= 30 && !result->show_all_findings) continue;
                    fprintf(f, "  [%s] ", elf_risk_string(e->risk));
                    report_print_safe(f, e->path);
                    fprintf(f, "\n      %s\n", e->risk_note);
                    if (e->imports[0]) fprintf(f, "      imports: %s\n", e->imports);
                    if (e->sha256[0]) fprintf(f, "      sha256: %s (%zu bytes, %s, %s)\n", e->sha256, e->file_size, elf_arch_string(e->e_machine), e->is_stripped ? "stripped" : "not stripped");
                    if (e->pkg_ref[0]) fprintf(f, "      package: %s\n", e->pkg_ref);
                    if (e->startup_ref[0]) { fprintf(f, "      referenced by: "); report_print_safe(f, e->startup_ref); fprintf(f, "\n"); }
                    listed++;
                }
            }
            if (flagged > listed) fprintf(f, "  (%zu more flagged binaries, use -v)\n", flagged - listed);
            fprintf(f, "\n");
        }
    }

    }

    if (display_sections & REPORT_SECTION_SECRETS) {
    /* Credentials: identical values (same fingerprint) are reported once with all their locations;
     * public certificates are listed separately, they are not secrets. */
    {
        size_t ns = result->num_secrets;
        char *done = calloc(ns + 1, 1);
        size_t unique = 0, certs = 0;
        for (size_t i = 0; done && i < ns; i++) {
            if (result->secrets[i].type == CERTIFICATE) { certs++; continue; }
            if (done[i]) continue;
            unique++;
            for (size_t j = i; j < ns; j++) if (!done[j] && report_same_secret(&result->secrets[i], &result->secrets[j])) done[j] = 1;
        }
        if (done) memset(done, 0, ns + 1);
        fprintf(f, "--- Secrets and credentials (%zu unique) ---\n", unique);
        for (size_t i = 0; done && i < ns; i++) {
            const secret_finding_t *s = &result->secrets[i];
            if (s->type == CERTIFICATE || done[i]) continue;
            size_t occ = 0;
            for (size_t j = i; j < ns; j++) if (!done[j] && report_same_secret(s, &result->secrets[j])) { done[j] = 1; occ++; }
            char sev[16];
            size_t k = 0;
            for (const char *p = secret_severity_string(s->severity); *p && k + 1 < sizeof(sev); p++) sev[k++] = (char)toupper((unsigned char)*p);
            sev[k] = '\0';
            fprintf(f, "  [%s] %s: %s\n", sev, secret_type_string(s->type), s->description);
            fprintf(f, "      confidence %.2f (unverified)%s", s->confidence, occ > 1 ? ", " : "");
            if (occ > 1) fprintf(f, "%zu occurrences", occ);
            fprintf(f, "\n");
            if (s->evidence[0]) fprintf(f, "      evidence: %s\n", s->evidence);
            fprintf(f, "      found in: ");
            size_t shown = 0;
            for (size_t j = i; j < ns && shown < 3; j++) {
                if (!report_same_secret(s, &result->secrets[j])) continue;
                if (shown) fprintf(f, ", ");
                if (result->secrets[j].source[0]) report_print_safe(f, result->secrets[j].source);
                else fprintf(f, "raw image");
                fprintf(f, " @0x%zx", result->secrets[j].offset);
                shown++;
            }
            if (occ > shown) fprintf(f, ", +%zu more", occ - shown);
            fprintf(f, "\n");
        }
        if (certs > 0) {
            memset(done, 0, ns + 1);
            fprintf(f, "\n--- Embedded certificates (%zu) ---\n", certs);
            for (size_t i = 0; done && i < ns; i++) {
                const secret_finding_t *s = &result->secrets[i];
                if (s->type != CERTIFICATE || done[i]) continue;
                size_t same = 1;
                for (size_t j = i + 1; j < ns; j++) {
                    const secret_finding_t *t = &result->secrets[j];
                    if (!done[j] && t->type == CERTIFICATE && strcmp(t->source, s->source) == 0) { done[j] = 1; same++; }
                }
                fprintf(f, "  %zu in ", same);
                report_print_safe(f, s->source[0] ? s->source : "(raw image)");
                fprintf(f, "\n");
            }
        }
        free(done);
    }
    fprintf(f, "\n");

    }

    if (display_sections & REPORT_SECTION_ENTROPY) {
    /* Entropy */
    if (result->entropy_values && result->entropy_count > 0) {
        static const char *sparks[] = {" ", " ", "\xe2\x96\x82", "\xe2\x96\x83", "\xe2\x96\x84", "\xe2\x96\x85", "\xe2\x96\x86", "\xe2\x96\x87", "\xe2\x96\x88"};
        size_t step = (result->entropy_count > 64) ? (result->entropy_count / 64) : 1;
        fprintf(f, "Entropy (each mark covers about %zu bytes; blank = near zero, full block = near 8 bits/byte): ", step * (result->entropy_window ? result->entropy_window : 1));
        for (size_t i = 0; i < result->entropy_count; i += step) {
            int idx = (int)result->entropy_values[i];
            if (idx < 0) idx = 0;
            if (idx > 8) idx = 8;
            fprintf(f, "%s", sparks[idx]);
        }
        fprintf(f, "\n\n");
    }

    }

    if (display_sections & REPORT_SECTION_SBOM) {
    /* SBOM */
    fprintf(f, "--- Components (SBOM) ---\n");
    if (result->num_components == 0) {
        fprintf(f, "  No components identified\n");
    } else {
        size_t folded = 0;
        char kver[64] = "";
        for (size_t i = 0; i < result->num_components; i++) {
            const component_t *c = &result->components[i];
            if (!result->show_all_findings && strncmp(c->name, "kmod-", 5) == 0) {
                folded++;
                if (!kver[0]) snprintf(kver, sizeof(kver), "%s", c->version);
                continue;
            }
            fprintf(f, "  %-24s %s (%s, %s)", c->name, c->version, c->source, c->ecosystem[0] ? c->ecosystem : "unknown");
            if (c->location[0]) { fprintf(f, " in "); report_print_safe(f, c->location); }
            fprintf(f, "\n");
        }
        if (folded > 0)
            fprintf(f, "  kmod-* x%zu kernel module packages, e.g. version %s (listed individually with -v and in the report files)\n", folded, kver);
    }
    fprintf(f, "\n");

    }

    if (display_sections & REPORT_SECTION_CVES) {
    /* CVEs */
    fprintf(f, "--- CVE Correlation Candidates (%zu) ---\n", result->num_cves);
    if (result->dataset_version && strcmp(result->dataset_version, "unavailable") == 0)
        fprintf(f, "  CVE correlation skipped: no readable local vulnerability mirror.\n");
    else
        fprintf(f, "  Candidates from local vulnerability mirror %s (%zu unique advisories). A match is not proof of vulnerability; vendor patches, backports, build options and reachability are not verified.\n",
                result->dataset_version ? result->dataset_version : "none", result->dataset_records);
    if (result->num_cves == 0) {
        fprintf(f, "  No CVE candidates returned\n");
    } else {
        for (size_t i = 0; i < result->num_cves; i++) {
            const cve_entry_t *c = &result->cves[i];
            fprintf(f, "  [%s] %s  %s %s: %s\n", c->severity, c->cve_id, c->component, c->matched_version, c->description);
            fprintf(f, "      %s", c->match);
            if (c->introduced_version[0]) fprintf(f, ", introduced: %s", c->introduced_version);
            if (c->fixed_version[0]) fprintf(f, ", fixed before: %s", c->fixed_version);
            if (c->affected_version[0]) fprintf(f, ", last affected: %s", c->affected_version);
            if (c->source[0]) fprintf(f, ", source: %s", c->source);
            if (c->ecosystem[0]) fprintf(f, ", ecosystem: %s", c->ecosystem);
            if (c->range_type[0]) fprintf(f, ", range: %s", c->range_type);
            if (c->range_start[0] || c->range_end[0]) {
                fprintf(f, ", version bounds: %c%s, %s%c",
                        c->range_start_inclusive ? '[' : '(',
                        c->range_start[0] ? c->range_start : "-infinity",
                        c->range_end[0] ? c->range_end : "+infinity",
                        c->range_end_inclusive ? ']' : ')');
            }
            if (c->cvss_vector[0]) fprintf(f, ", CVSS: %s", c->cvss_vector);
            if (c->condition[0]) fprintf(f, ", requires: %s", c->condition);
            if (c->matched_location[0]) { fprintf(f, ", component found in "); report_print_safe(f, c->matched_location); }
            fprintf(f, "\n");
            if (c->source_url[0]) { fprintf(f, "      advisory: "); report_print_safe(f, c->source_url); fprintf(f, "\n"); }
        }
    }

    }

    if (f != stdout && fclose(f) != 0) return -1;
    return 0;
}

int report_same_secret(const secret_finding_t *a, const secret_finding_t *b) {
    if (a->type != b->type) return 0;
    if (a->fingerprint && b->fingerprint) return a->fingerprint == b->fingerprint;
    return strcmp(a->description, b->description) == 0 && strcmp(a->source, b->source) == 0;
}
