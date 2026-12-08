/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#define _GNU_SOURCE
#include "automata/tree.h"
#include "automata/identify.h"
#include "automata/extract.h"
#include "automata/util.h"
#include "automata/hash.h"
#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#define TREE_MAX_DIR_DEPTH 64
#define NESTED_SUFFIX ".nested"
#define PER_FILE_SECRETS 64
#define PER_FILE_COMPONENTS 16
#define NESTED_MAX_RESULTS 32
#define OPKG_MAX_PACKAGES 4096

typedef struct {
    const char *base;
    const tree_limits_t *lim;
    tree_results_t *out;
    char **etc_paths;       /* small config/init files, kept to see which flagged binaries they mention */
    size_t n_etc, cap_etc;
} tree_ctx_t;

#define ETC_MAX_FILES 2000
#define ETC_MAX_SIZE  (128 * 1024)

void tree_limits_default(tree_limits_t *lim) {
    if (!lim) return;
    lim->analyze = 1;
    lim->recursive = 0;
    lim->max_depth = 4;
    lim->max_file_size = (size_t)64 * 1024 * 1024;
    lim->max_files = 200000;
    lim->max_total_bytes = (uint64_t)4 * 1024 * 1024 * 1024;
}

static const char *label_for(const tree_ctx_t *c, const char *path) {
    size_t n = c->base ? strlen(c->base) : 0;
    if (n > 0 && strncmp(path, c->base, n) == 0 && (path[n] == '/' || path[n] == '\0')) {
        const char *p = path + n;
        while (*p == '/') p++;
        if (*p != '\0') return p;
    }
    return path;
}

/* Web UI pages/scripts and UI string tables are full of "password=" variable names and labels. */
static int is_webui_file(const char *label) {
    const char *base = strrchr(label, '/');
    base = base ? base + 1 : label;
    const char *ext = strrchr(base, '.');
    if (ext) {
        static const char *exts[] = { ".htm", ".html", ".js", ".css", ".asp", ".jsp", ".xhtml", ".svg" };
        for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++)
            if (strcasecmp(ext, exts[i]) == 0) return 1;
    }
    return strcasestr(base, "strtab") != NULL || strcasestr(base, "string_table") != NULL ||
           strcasestr(base, "lang") == base || strcasestr(base, "locale") != NULL;
}

static int is_container(sig_type_t t) {
    return t == SIG_GZIP || t == SIG_XZ || t == SIG_LZMA || t == SIG_BZIP2 || t == SIG_ZSTD || t == SIG_LZ4 ||
           t == SIG_SQUASHFS_LE || t == SIG_SQUASHFS_BE || t == SIG_CRAMFS ||
           t == SIG_JFFS2_LE || t == SIG_JFFS2_BE || t == SIG_UBI;
}

static void add_component(tree_results_t *o, const component_t *c, const char *label) {
    for (size_t i = 0; i < o->num_components; i++) {
        if (strcasecmp(o->components[i].name, c->name) == 0 &&
            strcmp(o->components[i].version, c->version) == 0 &&
            strcmp(o->components[i].source, c->source) == 0 &&
            strcmp(o->components[i].ecosystem, c->ecosystem) == 0) return;
    }
    if (o->num_components >= o->max_components) { o->truncated = 1; return; }
    component_t *d = &o->components[o->num_components++];
    *d = *c;
    safe_strncpy(d->location, label, sizeof(d->location));
}

static void walk(tree_ctx_t *c, const char *dir, int depth, int dir_depth);

static void process_file(tree_ctx_t *c, const char *path, const struct stat *st, int depth) {
    tree_results_t *o = c->out;
    const tree_limits_t *lim = c->lim;

    if (st->st_size <= 0) return;
    size_t size = (size_t)st->st_size;
    if (o->files_scanned + o->files_skipped >= lim->max_files) { o->truncated = 1; return; }
    if (size > lim->max_file_size) { o->files_skipped++; return; }
    if (o->bytes_total + size > lim->max_total_bytes) { o->truncated = 1; o->files_skipped++; return; }

    mapped_file_t mf;
    if (map_file(path, &mf) != 0) { o->files_skipped++; return; }
    o->files_scanned++;
    o->bytes_total += size;
    const char *label = label_for(c, path);

    int unpacked = 0;   /* container whose contents were scanned instead: skip its raw (compressed) bytes */
    if (lim->recursive && depth < lim->max_depth && o->bytes_total < lim->max_total_bytes) {
        finding_t hdr;
        if (identify_header(mf.data, mf.size, &hdr) && is_container(hdr.type)) {
            char nested[4096];
            int n = snprintf(nested, sizeof(nested), "%s%s", path, NESTED_SUFFIX);
            if (n > 0 && (size_t)n < sizeof(nested)) {
                extract_result_t res[NESTED_MAX_RESULTS];
                size_t nres = 0;
                extract_all(mf.data, mf.size, nested, res, NESTED_MAX_RESULTS, &nres);
                for (size_t i = 0; i < nres; i++) o->bytes_total += res[i].decompressed;
                if (nres > 0) {
                    o->nested_extractions += nres;
                    unpacked = 1;
                    walk(c, nested, depth + 1, 0);
                }
            }
        }
    }
    if (lim->analyze && !unpacked) {
        if (elf_header_valid(mf.data, mf.size)) {
            if (o->num_elfs < o->max_elfs) {
                elf_info_t *e = &o->elfs[o->num_elfs];
                if (elf_parse_buf(mf.data, mf.size, e) == 0) {
                    safe_strncpy(e->path, label, sizeof(e->path));
                    elf_review(mf.data, mf.size, e);
                    if (e->risk >= 1) {
                        uint8_t digest[32];
                        sha256_hash(mf.data, mf.size, digest);
                        for (int k = 0; k < 32; k++) snprintf(e->sha256 + 2 * k, 3, "%02x", digest[k]);
                        e->file_size = mf.size;
                    }
                    o->num_elfs++;
                }
            } else {
                o->truncated = 1;
            }
        }

        secret_finding_t sec[PER_FILE_SECRETS];
        size_t nsec = 0;
        unsigned sflags = SECRETS_F_AUTODETECT | (elf_header_valid(mf.data, mf.size) ? SECRETS_F_BINARY : 0);
        if (is_webui_file(label)) sflags |= SECRETS_F_WEBUI;
        if (secrets_scan_ex(mf.data, mf.size, sec, PER_FILE_SECRETS, &nsec, sflags) == 0) {
            for (size_t i = 0; i < nsec; i++) {
                if (o->num_secrets >= o->max_secrets) { o->truncated = 1; break; }
                secret_finding_t *d = &o->secrets[o->num_secrets++];
                *d = sec[i];
                safe_strncpy(d->source, label, sizeof(d->source));
            }
        }

        component_t comps[PER_FILE_COMPONENTS];
        size_t ncomp = 0;
        if (sbom_scan(mf.data, mf.size, comps, PER_FILE_COMPONENTS, &ncomp) == 0) {
            if (ncomp > PER_FILE_COMPONENTS) ncomp = PER_FILE_COMPONENTS;
            for (size_t i = 0; i < ncomp; i++) add_component(o, &comps[i], label);
        }

        if (size <= ETC_MAX_SIZE && c->n_etc < ETC_MAX_FILES && !elf_header_valid(mf.data, mf.size) &&
            (strncmp(label, "etc/", 4) == 0 || strstr(label, "/etc/") != NULL)) {
            if (c->n_etc == c->cap_etc) {
                size_t nc = c->cap_etc ? c->cap_etc * 2 : 64;
                char **np = realloc(c->etc_paths, nc * sizeof(*np));
                if (np) { c->etc_paths = np; c->cap_etc = nc; }
            }
            if (c->n_etc < c->cap_etc) {
                char *dup = strdup(path);
                if (dup) c->etc_paths[c->n_etc++] = dup;
            }
        }

        /* OpenWrt package database: exact versions for every installed package */
        size_t ll = strlen(label);
        if (ll >= 11 && strcmp(label + ll - 11, "opkg/status") == 0) {
            component_t *pk = malloc(sizeof(component_t) * OPKG_MAX_PACKAGES);
            if (pk) {
                size_t npk = 0;
                if (sbom_parse_opkg_status(mf.data, mf.size, pk, OPKG_MAX_PACKAGES, &npk) == 0)
                    for (size_t i = 0; i < npk; i++) add_component(o, &pk[i], label);
                free(pk);
            }
        }
    }

    unmap_file(&mf);
}

static void walk(tree_ctx_t *c, const char *dir, int depth, int dir_depth) {
    if (dir_depth > TREE_MAX_DIR_DEPTH) { c->out->truncated = 1; return; }

    struct dirent **list = NULL;
    int n = scandir(dir, &list, NULL, alphasort);     /* sorted: reproducible reports */
    if (n < 0) return;

    for (int i = 0; i < n; i++) {
        const char *name = list[i]->d_name;
        if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
            char path[4096];
            int len = snprintf(path, sizeof(path), "%s/%s", dir, name);
            struct stat st;
            if (len > 0 && (size_t)len < sizeof(path) && lstat(path, &st) == 0) {
                if (S_ISDIR(st.st_mode)) {
                    size_t nl = strlen(name), sl = strlen(NESTED_SUFFIX);
                    /* *.nested directories are produced by (and walked from) their parent archive */
                    if (!(nl >= sl && strcmp(name + nl - sl, NESTED_SUFFIX) == 0))
                        walk(c, path, depth, dir_depth + 1);
                } else if (S_ISREG(st.st_mode)) {
                    process_file(c, path, &st, depth);
                }
                /* symlinks, devices, fifos, sockets: skipped, never followed */
            }
        }
        free(list[i]);
    }
    free(list);
}

static int word_in(const uint8_t *h, size_t hn, const char *w) {
    size_t wn = strlen(w);
    if (wn < 3 || hn < wn) return 0;
    for (size_t i = 0; i + wn <= hn; i++) {
        const uint8_t *p = memchr(h + i, w[0], hn - i - wn + 1);
        if (!p) return 0;
        i = (size_t)(p - h);
        if (memcmp(p, w, wn) == 0) {
            int before = (i == 0) || !(isalnum(h[i - 1]) || h[i - 1] == '_');
            int after = (i + wn == hn) || !(isalnum(h[i + wn]) || h[i + wn] == '_');
            if (before && after) return 1;
        }
    }
    return 0;
}

/* For flagged binaries: which package database entry and which init/config files refer to them. */
static void correlate(tree_ctx_t *c, size_t first_elf) {
    tree_results_t *o = c->out;
    size_t flagged[64], nflag = 0;
    for (size_t i = first_elf; i < o->num_elfs && nflag < 64; i++) {
        if (o->elfs[i].risk < 2) continue;
        const char *b = strrchr(o->elfs[i].path, '/');
        b = b ? b + 1 : o->elfs[i].path;
        for (size_t k = 0; k < o->num_components; k++) {
            if (strcmp(o->components[k].source, "opkg") == 0 && strcasecmp(o->components[k].name, b) == 0) {
                snprintf(o->elfs[i].pkg_ref, sizeof(o->elfs[i].pkg_ref), "%s %s (package database)", o->components[k].name, o->components[k].version);
                break;
            }
        }
        flagged[nflag++] = i;
    }
    if (nflag == 0) return;
    for (size_t f = 0; f < c->n_etc; f++) {
        mapped_file_t mf;
        if (map_file(c->etc_paths[f], &mf) != 0) continue;
        const char *label = label_for(c, c->etc_paths[f]);
        for (size_t k = 0; k < nflag; k++) {
            elf_info_t *e = &o->elfs[flagged[k]];
            const char *b = strrchr(e->path, '/');
            b = b ? b + 1 : e->path;
            size_t cur = strlen(e->startup_ref);
            if (cur + 4 < sizeof(e->startup_ref) && word_in(mf.data, mf.size, b)) {
                if (strstr(e->startup_ref, label) == NULL) {
                    int w = snprintf(e->startup_ref + cur, sizeof(e->startup_ref) - cur, "%s%s", cur ? ", " : "", label);
                    if (w < 0 || (size_t)w >= sizeof(e->startup_ref) - cur) e->startup_ref[cur] = '\0';   /* did not fit: drop it whole */
                }
            }
        }
        unmap_file(&mf);
    }
}

int tree_scan(const char *label_base, const char *path, const tree_limits_t *lim, tree_results_t *out) {
    if (!path || !out) return -1;
    tree_limits_t defaults;
    if (!lim) { tree_limits_default(&defaults); lim = &defaults; }

    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    tree_ctx_t c = { label_base, lim, out, NULL, 0, 0 };
    size_t first_elf = out->num_elfs;
    if (S_ISDIR(st.st_mode)) walk(&c, path, 0, 0);
    else if (S_ISREG(st.st_mode)) process_file(&c, path, &st, 0);
    else return -1;
    if (lim->analyze) correlate(&c, first_elf);
    for (size_t i = 0; i < c.n_etc; i++) free(c.etc_paths[i]);
    free(c.etc_paths);
    return 0;
}
