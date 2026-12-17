/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#define _POSIX_C_SOURCE 200809L
#include "automata/cve.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>

#define CVE_DEFAULT_DB "vulnerabilities.db"
#define CVE_QUERY \
    "SELECT a.id, a.summary, a.severity, a.source, a.source_url, " \
    "r.introduced, r.fixed, r.last_affected, r.range_type, r.exact_version, r.ecosystem, a.cvss_vector " \
    "FROM affected r JOIN advisories a ON a.id=r.advisory_id " \
    "WHERE r.package_name=?1 COLLATE NOCASE AND r.ecosystem=?2 COLLATE NOCASE ORDER BY a.id"
#define NVD_QUERY \
    "SELECT n.id,n.description,n.severity,n.source_url,m.version_start_including,m.version_start_excluding," \
    "m.version_end_including,m.version_end_excluding,m.criteria_version,m.criteria,n.cvss_vector " \
    "FROM cpe_mappings p JOIN nvd_cpe_matches m ON m.part=p.part AND m.vendor=p.vendor AND m.product=p.product " \
    "JOIN nvd_advisories n ON n.id=m.cve_id " \
    "WHERE p.package_name=?1 COLLATE NOCASE AND p.ecosystem=?2 COLLATE NOCASE " \
    "AND m.simple_applicability=1 AND m.vulnerable=1 ORDER BY n.id"

static char configured_path[1024];
static char dataset_version[128] = "unavailable";
static size_t dataset_records;

static int copy_text(char *dst, size_t cap, const unsigned char *src) {
    if (!dst || cap == 0) return -1;
    if (!src) { dst[0] = '\0'; return 0; }
    snprintf(dst, cap, "%s", (const char *)src);
    return 0;
}

int cve_set_database_path(const char *path) {
    if (!path) { configured_path[0] = '\0'; return 0; }
    if (!*path || strlen(path) >= sizeof(configured_path)) return -1;
    snprintf(configured_path, sizeof(configured_path), "%s", path);
    return 0;
}

const char *cve_database_path(void) {
    if (configured_path[0]) return configured_path;
    const char *env = getenv("AUTOMATA_CVE_DB");
    if (env && *env) return env;
    const char *home = getenv("HOME");
    static char fallback[1024];
    if (home && *home) {
        snprintf(fallback, sizeof(fallback), "%s/.local/share/automata/%s", home, CVE_DEFAULT_DB);
        return fallback;
    }
    return "./" CVE_DEFAULT_DB;
}

const char *cve_dataset_version(void) { return dataset_version; }
size_t cve_dataset_size(void) { return dataset_records; }

/* Version comparison helpers.
 *
 * OSV SEMVER ranges use SemVer precedence. OpenWrt opkg package versions and
 * NVD CPE version bounds are not necessarily SemVer (examples include
 * 1.0.2h, 2.6.36.4 and 1.28.4-2), so they use a conservative natural
 * comparison of numeric and alphabetic runs. We never strip vendor suffixes.
 */
static int parse_semver(const char *input, unsigned long long core[3],
                        const char **pre, size_t *pre_len) {
    if (!input || !*input) return 0;
    const char *p = (*input == 'v' || *input == 'V') ? input + 1 : input;
    for (int i = 0; i < 3; ++i) {
        if (!isdigit((unsigned char)*p)) return 0;
        if (*p == '0' && isdigit((unsigned char)p[1])) return 0;
        unsigned long long value = 0;
        while (isdigit((unsigned char)*p)) {
            unsigned digit = (unsigned)(*p++ - '0');
            if (value > (ULLONG_MAX - digit) / 10) return 0;
            value = value * 10 + digit;
        }
        core[i] = value;
        if (i < 2) {
            if (*p++ != '.') return 0;
        }
    }
    *pre = NULL;
    *pre_len = 0;
    if (*p == '-') {
        const char *begin = ++p;
        if (!*p) return 0;
        while (*p && *p != '+') {
            if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '-')) return 0;
            ++p;
        }
        if (p == begin) return 0;
        *pre = begin;
        *pre_len = (size_t)(p - begin);
    }
    if (*p == '+') {
        ++p;
        if (!*p) return 0;
        while (*p) {
            if (!(isalnum((unsigned char)*p) || *p == '.' || *p == '-')) return 0;
            ++p;
        }
    }
    return *p == '\0';
}

static int compare_numeric_text(const char *a, size_t an, const char *b, size_t bn) {
    while (an > 1 && *a == '0') { ++a; --an; }
    while (bn > 1 && *b == '0') { ++b; --bn; }
    if (an < bn) return -1;
    if (an > bn) return 1;
    int c = memcmp(a, b, an);
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

static int is_prerelease_suffix(const char *tail) {
    static const char *labels[] = {"alpha", "beta", "pre", "preview", "rc", "dev", "snapshot"};
    for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); ++i) {
        size_t n = strlen(labels[i]);
        if (strncasecmp(tail, labels[i], n) == 0) return 1;
    }
    return 0;
}

/* Natural ordering for upstream and OpenWrt versions. Numeric runs compare
 * numerically; alphabetic runs compare case-insensitively. A release suffix
 * such as OpenSSL's "h" sorts after the unsuffixed release, while known
 * prerelease labels (alpha, beta, rc, etc.) sort before it. */
static int version_compare_natural(const char *a, const char *b) {
    if (!a || !b) return 0;
    /* OpenWrt/opkg versions may have an epoch before ':'. */
    const char *ae = strchr(a, ':'), *be = strchr(b, ':');
    if (ae && be) {
        int epoch = compare_numeric_text(a, (size_t)(ae - a), b, (size_t)(be - b));
        if (epoch) return epoch;
        a = ae + 1; b = be + 1;
    } else if (ae) {
        int epoch = compare_numeric_text(a, (size_t)(ae - a), "0", 1);
        if (epoch) return epoch;
        a = ae + 1;
    } else if (be) {
        int epoch = compare_numeric_text("0", 1, b, (size_t)(be - b));
        if (epoch) return epoch;
        b = be + 1;
    }

    while (*a || *b) {
        while (*a && !isalnum((unsigned char)*a)) ++a;
        while (*b && !isalnum((unsigned char)*b)) ++b;
        if (!*a || !*b) {
            if (!*a && !*b) return 0;
            const char *tail = *a ? a : b;
            int side = *a ? 1 : -1;
            if (isdigit((unsigned char)*tail)) return side;
            return is_prerelease_suffix(tail) ? -side : side;
        }
        int an = isdigit((unsigned char)*a), bn = isdigit((unsigned char)*b);
        const char *as = a, *bs = b;
        while (*a && (isdigit((unsigned char)*a) == an) && isalnum((unsigned char)*a)) ++a;
        while (*b && (isdigit((unsigned char)*b) == bn) && isalnum((unsigned char)*b)) ++b;
        size_t al = (size_t)(a - as), bl = (size_t)(b - bs);
        int cmp = 0;
        if (an && bn) cmp = compare_numeric_text(as, al, bs, bl);
        else if (an != bn) cmp = an ? 1 : -1;
        else {
            size_t n = al < bl ? al : bl;
            for (size_t i = 0; i < n; ++i) {
                int ac = tolower((unsigned char)as[i]);
                int bc = tolower((unsigned char)bs[i]);
                if (ac != bc) { cmp = ac < bc ? -1 : 1; break; }
            }
            if (!cmp && al != bl) cmp = al < bl ? -1 : 1;
        }
        if (cmp) return cmp;
    }
    return 0;
}

static int version_compare_semver(const char *a, const char *b, int *valid) {
    unsigned long long av[3], bv[3];
    const char *apre, *bpre;
    size_t apl, bpl;
    if (!parse_semver(a, av, &apre, &apl) ||
        !parse_semver(b, bv, &bpre, &bpl)) {
        *valid = 0;
        return 0;
    }
    *valid = 1;
    for (int i = 0; i < 3; ++i)
        if (av[i] != bv[i]) return av[i] < bv[i] ? -1 : 1;
    if (!apre && !bpre) return 0;
    if (!apre) return 1;
    if (!bpre) return -1;

    /* SemVer prerelease identifiers: numeric identifiers sort before text. */
    size_t ai = 0, bi = 0;
    while (ai < apl || bi < bpl) {
        size_t ae = ai, be = bi;
        while (ae < apl && apre[ae] != '.') ++ae;
        while (be < bpl && bpre[be] != '.') ++be;
        if (ai >= apl) return -1;
        if (bi >= bpl) return 1;
        int ad = 1, bd = 1;
        for (size_t i = ai; i < ae; ++i) if (!isdigit((unsigned char)apre[i])) ad = 0;
        for (size_t i = bi; i < be; ++i) if (!isdigit((unsigned char)bpre[i])) bd = 0;
        int cmp = 0;
        if (ad && bd) cmp = compare_numeric_text(apre + ai, ae - ai, bpre + bi, be - bi);
        else if (ad != bd) cmp = ad ? -1 : 1;
        else {
            size_t n = (ae-ai) < (be-bi) ? (ae-ai) : (be-bi);
            for (size_t i = 0; i < n; ++i) {
                int ac = tolower((unsigned char)apre[ai+i]);
                int bc = tolower((unsigned char)bpre[bi+i]);
                if (ac != bc) { cmp = ac < bc ? -1 : 1; break; }
            }
            if (!cmp && ae-ai != be-bi) cmp = (ae-ai) < (be-bi) ? -1 : 1;
        }
        if (cmp) return cmp;
        ai = ae + (ae < apl ? 1 : 0);
        bi = be + (be < bpl ? 1 : 0);
    }
    return 0;
}

static int open_database(sqlite3 **db) {
    const char *path = cve_database_path();
    if (sqlite3_open_v2(path, db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, NULL) != SQLITE_OK) {
        if (*db) sqlite3_close(*db);
        *db = NULL;
        snprintf(dataset_version, sizeof(dataset_version), "unavailable");
        dataset_records = 0;
        return -1;
    }
    char osv_version[128] = "", nvd_version[128] = "";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(*db, "SELECT value FROM metadata WHERE key='dataset_version'", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) copy_text(osv_version, sizeof(osv_version), sqlite3_column_text(st, 0));
    sqlite3_finalize(st); st = NULL;
    if (sqlite3_prepare_v2(*db, "SELECT value FROM metadata WHERE key='nvd_synced_at'", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) copy_text(nvd_version, sizeof(nvd_version), sqlite3_column_text(st, 0));
    sqlite3_finalize(st); st = NULL;
    if (osv_version[0] && nvd_version[0])
        snprintf(dataset_version, sizeof(dataset_version), "OSV:%s|NVD:%s", osv_version, nvd_version);
    else if (osv_version[0]) snprintf(dataset_version, sizeof(dataset_version), "%s", osv_version);
    else if (nvd_version[0]) snprintf(dataset_version, sizeof(dataset_version), "NVD:%s", nvd_version);
    else snprintf(dataset_version, sizeof(dataset_version), "unknown-schema");

    dataset_records = 0;
    if (sqlite3_prepare_v2(*db, "SELECT count(*) FROM (SELECT id FROM advisories UNION SELECT id FROM nvd_advisories)", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        dataset_records = (size_t)sqlite3_column_int64(st, 0);
    } else {
        sqlite3_finalize(st); st = NULL;
        if (sqlite3_prepare_v2(*db, "SELECT count(*) FROM advisories", -1, &st, NULL) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW) dataset_records = (size_t)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st); st = NULL;
        if (sqlite3_prepare_v2(*db, "SELECT count(*) FROM nvd_advisories", -1, &st, NULL) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW) dataset_records += (size_t)sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
    return 0;
}

static int version_in_nvd_range(const char *version, const char *exact,
                                const char *start_inc, const char *start_exc,
                                const char *end_inc, const char *end_exc) {
    if (!version || !*version) return 0;
    if (exact && *exact && strcmp(exact, "*") != 0)
        return strcmp(version, exact) == 0;
    const char *bounds[] = {start_inc, start_exc, end_inc, end_exc};
    int has_bound = 0;
    for (size_t i = 0; i < 4; ++i)
        if (bounds[i] && *bounds[i]) has_bound = 1;
    if (!has_bound) return 0;
    if (start_inc && *start_inc && version_compare_natural(version, start_inc) < 0) return 0;
    if (start_exc && *start_exc && version_compare_natural(version, start_exc) <= 0) return 0;
    if (end_inc && *end_inc && version_compare_natural(version, end_inc) > 0) return 0;
    if (end_exc && *end_exc && version_compare_natural(version, end_exc) >= 0) return 0;
    return 1;
}

static int already_reported(const cve_entry_t *out, size_t count,
                            const char *id, const component_t *comp) {
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(out[i].cve_id, id ? id : "") == 0 &&
            strcmp(out[i].component, comp->name) == 0 &&
            strcmp(out[i].ecosystem, comp->ecosystem) == 0) return 1;
    }
    return 0;
}

int cve_check(const component_t *components, size_t num_components,
              cve_entry_t *out, size_t max, size_t *out_count) {
    if ((!components && num_components) || !out_count || (!out && max)) return -1;
    *out_count = 0;
    sqlite3 *db = NULL;
    if (open_database(&db) != 0) return 0;
    if (!num_components || !max) { sqlite3_close(db); return 0; }

    size_t count = 0;
    int query_error = 0;
    sqlite3_stmt *query = NULL;
    int osv_available = 0, nvd_available = 0;
    if (sqlite3_prepare_v2(db, CVE_QUERY, -1, &query, NULL) == SQLITE_OK) {
        osv_available = 1;
        for (size_t i = 0; i < num_components && count < max; ++i) {
            const component_t *comp = &components[i];
            if (!comp->name[0] || !comp->version[0] || !comp->ecosystem[0]) continue;
            sqlite3_reset(query); sqlite3_clear_bindings(query);
            sqlite3_bind_text(query, 1, comp->name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(query, 2, comp->ecosystem, -1, SQLITE_TRANSIENT);
            int step_rc;
            while (count < max && (step_rc = sqlite3_step(query)) == SQLITE_ROW) {
                const char *introduced = (const char *)sqlite3_column_text(query, 5);
                const char *fixed = (const char *)sqlite3_column_text(query, 6);
                const char *last = (const char *)sqlite3_column_text(query, 7);
                const char *range_type = (const char *)sqlite3_column_text(query, 8);
                const char *exact = (const char *)sqlite3_column_text(query, 9);
                int matched = exact && *exact && strcmp(comp->version, exact) == 0;
                if (!matched && range_type &&
                    (strcmp(range_type, "SEMVER") == 0 ||
                     (strcmp(range_type, "ECOSYSTEM") == 0 &&
                      strcasecmp(comp->ecosystem, "OpenWrt") == 0))) {
                    int valid = 1;
                    int (*compare)(const char *, const char *, int *) = NULL;
                    if (strcmp(range_type, "SEMVER") == 0)
                        compare = version_compare_semver;
                    int above_intro = 1, below_fixed = 1, at_or_below_last = 1;
                    if (introduced && *introduced && strcmp(introduced, "0") != 0) {
                        int cmp = compare ? compare(comp->version, introduced, &valid)
                                          : version_compare_natural(comp->version, introduced);
                        above_intro = valid && cmp >= 0;
                    }
                    if (fixed && *fixed) {
                        int cmp = compare ? compare(comp->version, fixed, &valid)
                                          : version_compare_natural(comp->version, fixed);
                        below_fixed = valid && cmp < 0;
                    }
                    if (last && *last) {
                        int cmp = compare ? compare(comp->version, last, &valid)
                                          : version_compare_natural(comp->version, last);
                        at_or_below_last = valid && cmp <= 0;
                    }
                    matched = valid && above_intro && below_fixed && at_or_below_last;
                }
                if (!matched) continue;
                const char *id = (const char *)sqlite3_column_text(query, 0);
                if (already_reported(out, count, id, comp)) continue;
                cve_entry_t *entry = &out[count++]; memset(entry, 0, sizeof(*entry));
                copy_text(entry->cve_id, sizeof(entry->cve_id), sqlite3_column_text(query, 0));
                copy_text(entry->component, sizeof(entry->component), (const unsigned char *)comp->name);
                copy_text(entry->description, sizeof(entry->description), sqlite3_column_text(query, 1));
                copy_text(entry->severity, sizeof(entry->severity), sqlite3_column_text(query, 2));
                copy_text(entry->source, sizeof(entry->source), sqlite3_column_text(query, 3));
                copy_text(entry->source_url, sizeof(entry->source_url), sqlite3_column_text(query, 4));
                copy_text(entry->range_type, sizeof(entry->range_type), sqlite3_column_text(query, 8));
                copy_text(entry->ecosystem, sizeof(entry->ecosystem), sqlite3_column_text(query, 10));
                copy_text(entry->cvss_vector, sizeof(entry->cvss_vector), sqlite3_column_text(query, 11));
                copy_text(entry->introduced_version, sizeof(entry->introduced_version), sqlite3_column_text(query, 5));
                copy_text(entry->fixed_version, sizeof(entry->fixed_version), sqlite3_column_text(query, 6));
                copy_text(entry->affected_version, sizeof(entry->affected_version), sqlite3_column_text(query, 7));
                copy_text(entry->matched_version, sizeof(entry->matched_version), (const unsigned char *)comp->version);
                copy_text(entry->matched_source, sizeof(entry->matched_source), (const unsigned char *)comp->source);
                copy_text(entry->matched_location, sizeof(entry->matched_location), (const unsigned char *)comp->location);
                copy_text(entry->range_start, sizeof(entry->range_start), sqlite3_column_text(query, 5));
                copy_text(entry->range_end, sizeof(entry->range_end),
                          (const unsigned char *)((last && *last) ? last : ((fixed && *fixed) ? fixed : "")));
                entry->range_start_inclusive = introduced && *introduced;
                entry->range_end_inclusive = (last && *last) ? 1 : 0;
                snprintf(entry->match, sizeof(entry->match), "VERSION_RANGE_MATCH");
            }
            if (count < max && step_rc != SQLITE_DONE) { query_error = 1; break; }
        }
        sqlite3_finalize(query); query = NULL;
    }

    /* NVD matching requires an explicit package->CPE mapping and a simple,
     * single-product OR applicability statement. Complex Boolean trees remain
     * stored in the mirror but are deliberately not flattened into a match. */
    if (!query_error && count < max && sqlite3_prepare_v2(db, NVD_QUERY, -1, &query, NULL) == SQLITE_OK) {
        nvd_available = 1;
        for (size_t i = 0; i < num_components && count < max; ++i) {
            const component_t *comp = &components[i];
            if (!comp->name[0] || !comp->version[0] || !comp->ecosystem[0]) continue;
            sqlite3_reset(query); sqlite3_clear_bindings(query);
            sqlite3_bind_text(query, 1, comp->name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(query, 2, comp->ecosystem, -1, SQLITE_TRANSIENT);
            int step_rc;
            while (count < max && (step_rc = sqlite3_step(query)) == SQLITE_ROW) {
                const char *start_inc = (const char *)sqlite3_column_text(query, 4);
                const char *start_exc = (const char *)sqlite3_column_text(query, 5);
                const char *end_inc = (const char *)sqlite3_column_text(query, 6);
                const char *end_exc = (const char *)sqlite3_column_text(query, 7);
                const char *exact = (const char *)sqlite3_column_text(query, 8);
                if (!version_in_nvd_range(comp->version, exact, start_inc, start_exc, end_inc, end_exc)) continue;
                const char *id = (const char *)sqlite3_column_text(query, 0);
                if (already_reported(out, count, id, comp)) continue;
                cve_entry_t *entry = &out[count++]; memset(entry, 0, sizeof(*entry));
                copy_text(entry->cve_id, sizeof(entry->cve_id), sqlite3_column_text(query, 0));
                copy_text(entry->component, sizeof(entry->component), (const unsigned char *)comp->name);
                copy_text(entry->description, sizeof(entry->description), sqlite3_column_text(query, 1));
                copy_text(entry->severity, sizeof(entry->severity), sqlite3_column_text(query, 2));
                copy_text(entry->source, sizeof(entry->source), (const unsigned char *)"NVD");
                copy_text(entry->source_url, sizeof(entry->source_url), sqlite3_column_text(query, 3));
                copy_text(entry->range_type, sizeof(entry->range_type), (const unsigned char *)"CPE");
                copy_text(entry->ecosystem, sizeof(entry->ecosystem), (const unsigned char *)comp->ecosystem);
                copy_text(entry->cvss_vector, sizeof(entry->cvss_vector), sqlite3_column_text(query, 10));
                /* Preserve CPE bound inclusivity explicitly. Do not mislabel an
                 * inclusive upper bound as a fixed-before version. */
                const char *start_bound = (start_inc && *start_inc) ? start_inc : start_exc;
                const char *end_bound = (end_inc && *end_inc) ? end_inc : end_exc;
                if (exact && *exact && strcmp(exact, "*") != 0) {
                    copy_text(entry->range_start, sizeof(entry->range_start), sqlite3_column_text(query, 8));
                    copy_text(entry->range_end, sizeof(entry->range_end), sqlite3_column_text(query, 8));
                    entry->range_start_inclusive = 1;
                    entry->range_end_inclusive = 1;
                    snprintf(entry->match, sizeof(entry->match), "NVD_CPE_EXACT_MATCH");
                } else {
                    copy_text(entry->range_start, sizeof(entry->range_start), (const unsigned char *)(start_bound ? start_bound : ""));
                    copy_text(entry->range_end, sizeof(entry->range_end), (const unsigned char *)(end_bound ? end_bound : ""));
                    entry->range_start_inclusive = start_bound && *start_bound && !(start_exc && *start_exc);
                    entry->range_end_inclusive = end_bound && *end_bound && (end_inc && *end_inc);
                    snprintf(entry->match, sizeof(entry->match), "NVD_CPE_RANGE_MATCH");
                }
                copy_text(entry->matched_version, sizeof(entry->matched_version), (const unsigned char *)comp->version);
                copy_text(entry->matched_source, sizeof(entry->matched_source), (const unsigned char *)comp->source);
                copy_text(entry->matched_location, sizeof(entry->matched_location), (const unsigned char *)comp->location);
            }
            if (count < max && step_rc != SQLITE_DONE) { query_error = 1; break; }
        }
        sqlite3_finalize(query); query = NULL;
    }
    sqlite3_close(db);
    if (!osv_available && !nvd_available) {
        snprintf(dataset_version, sizeof(dataset_version), "unavailable");
        dataset_records = 0;
    }
    if (query_error) { snprintf(dataset_version, sizeof(dataset_version), "unavailable"); dataset_records = 0; *out_count = 0; return -1; }
    *out_count = count;
    return 0;
}
