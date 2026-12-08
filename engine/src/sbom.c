/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#include "automata/sbom.h"
#include "automata/util.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

typedef struct {
    const char *prefix;     /* string to search for */
    size_t prefix_len;
    const char *comp_name;  /* normalized component name */
    int version_follows;    /* 1 = version comes right after prefix */
} comp_pattern_t;

static const comp_pattern_t patterns[] = {
    { "OpenSSL ",        8,  "openssl",      1 },
    { "BusyBox v",       9,  "busybox",      1 },
    { "dropbear_",       9,  "dropbear",     1 },
    { "Dropbear v",      10, "dropbear",     1 },
    { "lighttpd/",       9,  "lighttpd",     1 },
    { "Linux version ",  14, "linux-kernel", 1 },
    { "dnsmasq-",        8,  "dnsmasq",      1 },
    { "iptables v",      10, "iptables",     1 },
    { "uClibc ",         7,  "uclibc",       1 },
    { "musl libc ",      10, "musl",         1 },
    { "mini_httpd/",     11, "mini_httpd",   1 },
    { "sshd: ",          6,  "openssh",      1 },
    { "OpenSSH_",        8,  "openssh",      1 },
    { "curl ",           5,  "curl",         1 },
    { "nginx/",          6,  "nginx",        1 },
    { "mbed TLS ",       9,  "mbedtls",      1 },
    { "MiniUPnPd/",      10, "miniupnpd",    1 },
    { "miniupnpd/",      10, "miniupnpd",    1 }
};

static const size_t num_patterns = sizeof(patterns) / sizeof(patterns[0]);

static int is_version_char(char c) {
    if ((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
        return 1;
    }
    return 0;
}

int sbom_scan(const uint8_t *data, size_t size, component_t *out, size_t max, size_t *out_count) {
    if (data == NULL || out_count == NULL) {
        return -1;
    }
    if (out == NULL && max > 0) {
        return -1;
    }

    *out_count = 0;
    if (size == 0) {
        return 0;
    }

    size_t count = 0;

    uint8_t is_first[256];
    memset(is_first, 0, sizeof(is_first));
    for (size_t p = 0; p < num_patterns; p++) is_first[(uint8_t)patterns[p].prefix[0]] = 1;

    for (size_t i = 0; i < size; i++) {
        if (!is_first[data[i]]) continue;
        for (size_t p = 0; p < num_patterns; p++) {
            const comp_pattern_t *pat = &patterns[p];
            if (data[i] != (uint8_t)pat->prefix[0]) {
                continue;
            }
            if (size - i < pat->prefix_len) {
                continue;
            }
            if (memcmp(data + i, pat->prefix, pat->prefix_len) != 0) {
                continue;
            }

            size_t vstart = i + pat->prefix_len;
            while (vstart < size && data[vstart] == ' ') {
                vstart++;
            }

            if (vstart < size && (data[vstart] == 'v' || data[vstart] == 'V')) {
                if (vstart + 1 < size && data[vstart + 1] >= '0' && data[vstart + 1] <= '9') {
                    vstart++;
                }
            }

            /* Version must start with a digit */
            if (vstart >= size || data[vstart] < '0' || data[vstart] > '9') {
                continue;
            }

            char version[64];
            size_t vlen = 0;
            while (vlen < sizeof(version) - 1 && vstart + vlen < size) {
                char c = (char)data[vstart + vlen];
                if (!is_version_char(c)) {
                    break;
                }
                version[vlen++] = c;
            }
            version[vlen] = '\0';

            /* Trim trailing punctuation */
            while (vlen > 0 && (version[vlen - 1] == '.' || version[vlen - 1] == '-' || version[vlen - 1] == '_')) {
                version[--vlen] = '\0';
            }

            if (vlen == 0) {
                continue;
            }

            /* Check deduplication */
            int duplicate = 0;
            for (size_t k = 0; k < count; k++) {
                if (k < max) {
                    if (strcmp(out[k].name, pat->comp_name) == 0 &&
                        strcmp(out[k].version, version) == 0) {
                        duplicate = 1;
                        break;
                    }
                }
            }

            if (!duplicate) {
                if (count < max && out != NULL) {
                    safe_strncpy(out[count].name, pat->comp_name, sizeof(out[count].name));
                    safe_strncpy(out[count].version, version, sizeof(out[count].version));
                    safe_strncpy(out[count].source, "string", sizeof(out[count].source));
                    safe_strncpy(out[count].ecosystem, "unknown", sizeof(out[count].ecosystem));
                }
                count++;
            }

            /* Advance index past this pattern and version */
            if (pat->prefix_len + vlen > 1) {
                i += (pat->prefix_len + vlen - 1);
            }
            break;
        }
    }

    *out_count = (count > max) ? max : count;   /* never report more than was stored */
    return 0;
}


/* ── OpenWrt/opkg package database ──
 * /usr/lib/opkg/status lists every installed package with its exact version, which is a
 * far better SBOM source than guessing from strings in binaries. */
typedef struct { const char *opkg_name; const char *canonical; } opkg_alias_t;

static const opkg_alias_t opkg_aliases[] = {
    { "kernel",        "linux-kernel" },
    { "libopenssl",    "openssl" },
    { "libcurl",       "curl" },
    { "libmbedtls",    "mbedtls" },
    { "libnettle",     "nettle" },
    { "libjson-c",     "json-c" },
    { "libuci",        "uci" },
    { "libubox",       "libubox" },
    { "dnsmasq-full",  "dnsmasq" },
    { "dnsmasq-dhcpv6","dnsmasq" },
    { "wpad-mini",     "wpad" },
    { "wpad-basic",    "wpad" }
};

static int opkg_status_is_installed(const char *status) {
    if (!status || !*status) return 0;
    const char *end = status + strlen(status);
    while (end > status && isspace((unsigned char)end[-1])) --end;
    const char *begin = end;
    while (begin > status && !isspace((unsigned char)begin[-1])) --begin;
    return (size_t)(end - begin) == strlen("installed") &&
           memcmp(begin, "installed", strlen("installed")) == 0;
}

static void opkg_emit(component_t *out, size_t max, size_t *count,
                      const char *name, const char *version, const char *status) {
    if (!name[0] || !version[0] || !opkg_status_is_installed(status) || *count >= max) return;
    const char *canonical = name;
    for (size_t a = 0; a < sizeof(opkg_aliases) / sizeof(opkg_aliases[0]); ++a) {
        if (strcmp(name, opkg_aliases[a].opkg_name) == 0) {
            canonical = opkg_aliases[a].canonical;
            break;
        }
    }
    for (size_t i = 0; i < *count; ++i) {
        if (strcmp(out[i].name, canonical) == 0 && strcmp(out[i].version, version) == 0 &&
            strcmp(out[i].ecosystem, "OpenWrt") == 0) return;
    }
    component_t *c = &out[(*count)++];
    memset(c, 0, sizeof(*c));
    safe_strncpy(c->name, canonical, sizeof(c->name));
    safe_strncpy(c->version, version, sizeof(c->version));
    safe_strncpy(c->source, "opkg", sizeof(c->source));
    safe_strncpy(c->ecosystem, "OpenWrt", sizeof(c->ecosystem));
}

int sbom_parse_opkg_status(const uint8_t *data, size_t size, component_t *out, size_t max, size_t *out_count) {
    if (!data || !out_count || (!out && max > 0)) return -1;
    *out_count = 0;
    char name[128] = "", version[128] = "", status[64] = "";
    size_t i = 0, count = 0;
    while (i < size) {
        size_t line_start = i;
        while (i < size && data[i] != '\n') ++i;
        size_t len = i - line_start;
        if (i < size) ++i;
        while (len > 0 && data[line_start + len - 1] == '\r') --len;

        if (len == 0) {
            opkg_emit(out, max, &count, name, version, status);
            name[0] = version[0] = status[0] = '\0';
            continue;
        }
        if (len >= 9 && memcmp(data + line_start, "Package: ", 9) == 0) {
            size_t n = len - 9; if (n >= sizeof(name)) n = sizeof(name) - 1;
            memcpy(name, data + line_start + 9, n); name[n] = '\0';
        } else if (len >= 9 && memcmp(data + line_start, "Version: ", 9) == 0) {
            size_t n = len - 9; if (n >= sizeof(version)) n = sizeof(version) - 1;
            memcpy(version, data + line_start + 9, n); version[n] = '\0';
        } else if (len >= 8 && memcmp(data + line_start, "Status: ", 8) == 0) {
            size_t n = len - 8; if (n >= sizeof(status)) n = sizeof(status) - 1;
            memcpy(status, data + line_start + 8, n); status[n] = '\0';
        }
    }
    opkg_emit(out, max, &count, name, version, status);
    *out_count = count;
    return 0;
}
