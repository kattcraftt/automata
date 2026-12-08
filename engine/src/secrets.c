/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#include "automata/secrets.h"
#include "automata/hash.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

const char *secret_type_string(secret_type_t type) {
    switch (type) {
        case PRIVATE_KEY: return "PRIVATE_KEY";
        case CERTIFICATE: return "CERTIFICATE";
        case PASSWORD: return "PASSWORD";
        case API_KEY: return "API_KEY";
        case SSH_KEY: return "SSH_KEY";
        case AWS_KEY: return "AWS_KEY";
        case GENERIC_TOKEN: return "GENERIC_TOKEN";
        case HARDCODED_CRED: return "HARDCODED_CRED";
        case PASSWORD_HASH: return "PASSWORD_HASH";
        case DEFAULT_CREDENTIAL: return "DEFAULT_CREDENTIAL";
        case PLACEHOLDER_CREDENTIAL: return "PLACEHOLDER_CREDENTIAL";
        case EMPTY_PASSWORD: return "EMPTY_PASSWORD";
        default: return "UNKNOWN";
    }
}

const char *secret_severity_string(int severity) {
    switch (severity) {
        case SECRET_SEV_CRITICAL: return "critical";
        case SECRET_SEV_HIGH: return "high";
        case SECRET_SEV_MEDIUM: return "medium";
        case SECRET_SEV_LOW: return "low";
        default: return "info";
    }
}

typedef struct {
    const char *pattern;
    size_t len;
    secret_type_t type;
    float confidence;
    int severity;
    const char *description;
    int case_insensitive;    /* 1 = use tolower comparison */
    int text_only;           /* 1 = keyword pattern: ignored in compiled binaries and web UI files */
    int value_check;         /* 1 = a literal value must follow (not "$var", "%s", "{x}", "a.b.c", label text) */
    int pem_body;            /* 1 = a base64 body must follow the BEGIN line */
    int special;             /* 2 = AWS key boundaries, 3 = password keyword (classified by value) */
} secret_pattern_t;

static const secret_pattern_t patterns[] = {
    { "-----BEGIN RSA PRIVATE KEY-----", 31, PRIVATE_KEY, 1.0f, SECRET_SEV_HIGH, "RSA Private Key", 0, 0, 0, 1, 0 },
    { "-----BEGIN EC PRIVATE KEY-----", 30, PRIVATE_KEY, 1.0f, SECRET_SEV_HIGH, "EC Private Key", 0, 0, 0, 1, 0 },
    { "-----BEGIN PRIVATE KEY-----", 27, PRIVATE_KEY, 1.0f, SECRET_SEV_HIGH, "PEM Private Key", 0, 0, 0, 1, 0 },
    { "-----BEGIN DSA PRIVATE KEY-----", 31, PRIVATE_KEY, 1.0f, SECRET_SEV_HIGH, "DSA Private Key", 0, 0, 0, 1, 0 },
    { "-----BEGIN CERTIFICATE-----", 27, CERTIFICATE, 0.9f, SECRET_SEV_INFO, "X.509 Certificate", 0, 0, 0, 1, 0 },
    { "-----BEGIN SSH", 14, SSH_KEY, 1.0f, SECRET_SEV_HIGH, "SSH Key", 0, 0, 0, 1, 0 },
    { "ssh-rsa AAAA", 12, SSH_KEY, 0.9f, SECRET_SEV_INFO, "SSH RSA Public Key", 0, 0, 0, 0, 0 },
    { "ssh-ed25519 AAAA", 16, SSH_KEY, 0.9f, SECRET_SEV_INFO, "SSH Ed25519 Public Key", 0, 0, 0, 0, 0 },
    { "AKIA", 4, AWS_KEY, 0.8f, SECRET_SEV_HIGH, "AWS Access Key", 0, 1, 0, 0, 2 },
    { "password=", 9, PASSWORD, 0.6f, SECRET_SEV_HIGH, "Hardcoded plaintext password", 1, 1, 1, 0, 3 },
    { "passwd=", 7, PASSWORD, 0.6f, SECRET_SEV_HIGH, "Hardcoded plaintext password", 1, 1, 1, 0, 3 },
    { "secret_key=", 11, GENERIC_TOKEN, 0.7f, SECRET_SEV_MEDIUM, "Secret key assignment", 0, 1, 1, 0, 0 },
    { "api_key=", 8, API_KEY, 0.7f, SECRET_SEV_MEDIUM, "API key assignment", 0, 1, 1, 0, 0 },
    { "token=", 6, GENERIC_TOKEN, 0.5f, SECRET_SEV_MEDIUM, "Token assignment", 0, 1, 1, 0, 0 },
    { "Authorization: Bearer ", 22, GENERIC_TOKEN, 0.7f, SECRET_SEV_MEDIUM, "Bearer token", 0, 1, 1, 0, 0 }
};

static const size_t num_patterns = sizeof(patterns) / sizeof(patterns[0]);

static int is_b64(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
}

/* A real PEM block has a base64 body after the BEGIN line. Libraries such as mbedTLS carry the
 * header text as a parser constant with nothing after it. `pos` is just after the matched text.
 * On success *fp is a fingerprint of the first body bytes, so identical copies can be recognised. */
static int pem_body_fp(const uint8_t *d, size_t size, size_t pos, uint64_t *fp) {
    size_t i = pos;
    size_t limit = (i + 80 < size) ? i + 80 : size;
    while (i < limit && d[i] != '\n') i++;               /* finish the BEGIN line (the SSH pattern stops mid-line) */
    if (i >= size) return 0;
    i++;
    uint8_t buf[128];
    size_t nb = 0;
    size_t end = (i + 8192 < size) ? i + 8192 : size;
    while (i < end && nb < sizeof(buf)) {
        size_t ls = i;
        int colon = 0;
        while (i < end && d[i] != '\n') { if (d[i] == ':') colon = 1; i++; }
        size_t le = i;
        if (i < end) i++;
        if (colon) continue;                              /* "Proc-Type: 4,ENCRYPTED" style header lines */
        for (size_t k = ls; k < le && nb < sizeof(buf); k++) {
            uint8_t c = d[k];
            if (c == '\r' || c == ' ') continue;
            if (!is_b64(c)) goto done;                    /* "-----END", NUL or anything else ends the body */
            buf[nb++] = c;
        }
    }
done:
    if (nb < 40) return 0;
    *fp = hash_fnv1a(buf, nb);
    return 1;
}

/* Locate the value after "key=". Returns its length (0 = nothing usable). */
static size_t value_span(const uint8_t *d, size_t size, size_t pos, size_t *start_out, int *quoted_out) {
    if (pos >= size) return 0;
    uint8_t q = 0;
    if (d[pos] == '"' || d[pos] == '\'') { q = d[pos]; pos++; }
    size_t start = pos, n = 0;
    if (q) {
        while (pos + n < size && n < 128 && d[pos + n] >= 0x20 && d[pos + n] < 0x7f && d[pos + n] != q) n++;
        if (pos + n >= size || d[pos + n] != q) return 0;       /* unterminated: not a literal */
    } else {
        while (pos + n < size) {
            uint8_t c = d[pos + n];
            if (c <= 0x20 || c > 0x7e || c == '"' || c == '\'' || c == '&' || c == ';' || c == '|' || c == ',' || c == ')') break;
            n++;
        }
    }
    *start_out = start;
    *quoted_out = q != 0;
    return n;
}

/* A hard-coded value is a literal: not empty, not a variable/format reference, not code such as
 * "cf.pwd.value", and not a multi-word UI label such as "Nuova password". */
static int value_is_literal(const uint8_t *v, size_t n, int quoted) {
    if (n < 4) return 0;
    if (v[0] == '$' || v[0] == '%' || v[0] == '{' || v[0] == '<' || v[0] == '(' || v[0] == '@' || v[0] == '[') return 0;
    int has_dot = 0, ident_chain = 1;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = v[i];
        if (quoted && (c == ' ' || c == '\t')) return 0;         /* label text */
        if (c == '(' || c == '[') return 0;                       /* function call / index: code */
        if (c == '.') {
            has_dot = 1;
            if (i + 1 >= n || !(isalpha(v[i + 1]) || v[i + 1] == '_')) ident_chain = 0;
        } else if (!(isalnum(c) || c == '_')) {
            ident_chain = 0;
        }
    }
    if (has_dot && ident_chain && (isalpha(v[0]) || v[0] == '_')) return 0;   /* member access */
    return 1;
}

static int is_hex_str(const uint8_t *v, size_t n) {
    for (size_t i = 0; i < n; i++) if (!isxdigit(v[i])) return 0;
    return n > 0;
}

static int in_list(const char *s, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++) if (strcmp(s, list[i]) == 0) return 1;
    return 0;
}

/* Classify the value of a password keyword: template text, a well-known default, a hash, or a plaintext password. */
static void classify_password(const uint8_t *v, size_t n, secret_type_t *type, float *conf, int *sev, char *desc, size_t dsz, char *evid, size_t esz) {
    static const char *const placeholders[] = { "password", "passwd", "username", "user", "changeme", "change_me", "example",
                                                "yourpassword", "your_password", "secret", "test", "xxxx", "xxxxxx", "******" };
    static const char *const defaults[] = { "admin", "root", "1234", "12345", "123456", "0000", "guest", "default", "pass", "1111", "toor", "admin123" };
    static const struct { const char *md5; const char *plain; } known_md5[] = {
        { "5f4dcc3b5aa765d61d8327deb882cf99", "password" }, { "21232f297a57a5a743894a0e4a801fc3", "admin" },
        { "81dc9bdb52d04dc20036dbd8313ed055", "1234" },     { "e10adc3949ba59abbe56e057f20f883e", "123456" },
        { "827ccb0eea8a706c4c34a16891f84e7b", "12345" }
    };
    char low[65];
    size_t ln = n < sizeof(low) - 1 ? n : sizeof(low) - 1;
    for (size_t i = 0; i < ln; i++) low[i] = (char)tolower(v[i]);
    low[ln] = '\0';

    if (n == 32 && is_hex_str(v, n)) {
        for (size_t k = 0; k < sizeof(known_md5) / sizeof(known_md5[0]); k++) {
            if (strcmp(low, known_md5[k].md5) == 0) {
                *type = DEFAULT_CREDENTIAL; *conf = 0.95f; *sev = SECRET_SEV_HIGH;
                snprintf(desc, dsz, "Default password hash (MD5 of \"%s\")", known_md5[k].plain);
                snprintf(evid, esz, "algorithm=MD5 plaintext=%s", known_md5[k].plain);
                return;
            }
        }
        *type = PASSWORD_HASH; *conf = 0.8f; *sev = SECRET_SEV_MEDIUM;
        snprintf(desc, dsz, "Unsalted MD5 password hash");
        snprintf(evid, esz, "algorithm=MD5 length=32");
        return;
    }
    if (n == 40 && is_hex_str(v, n)) {
        *type = PASSWORD_HASH; *conf = 0.7f; *sev = SECRET_SEV_MEDIUM;
        snprintf(desc, dsz, "Unsalted SHA-1 password hash");
        snprintf(evid, esz, "algorithm=SHA-1 length=40");
        return;
    }
    if (in_list(low, placeholders, sizeof(placeholders) / sizeof(placeholders[0]))) {
        *type = PLACEHOLDER_CREDENTIAL; *conf = 0.9f; *sev = SECRET_SEV_LOW;
        snprintf(desc, dsz, "Placeholder password value");
        snprintf(evid, esz, "value=%s (template text, not a real credential unless the config is used as-is)", low);
        return;
    }
    if (in_list(low, defaults, sizeof(defaults) / sizeof(defaults[0]))) {
        *type = DEFAULT_CREDENTIAL; *conf = 0.8f; *sev = SECRET_SEV_MEDIUM;
        snprintf(desc, dsz, "Default password value");
        snprintf(evid, esz, "value=%s", low);
        return;
    }
    snprintf(evid, esz, "value_length=%zu preview=%c%c***", n, v[0], n > 1 ? v[1] : '*');   /* never echo the secret */
}

static int looks_binary(const uint8_t *d, size_t size) {
    size_t n = size < 4096 ? size : 4096;
    return n > 0 && memchr(d, 0, n) != NULL;
}

/* ── /etc/passwd and /etc/shadow style account lines ── */

static int all_digits_or_empty(const uint8_t *s, size_t n) {
    if (n > 10) return 0;
    for (size_t i = 0; i < n; i++) if (!isdigit(s[i])) return 0;
    return 1;
}

static const char *hash_algorithm(const uint8_t *f, size_t n) {
    if (n >= 3 && f[0] == '$' && f[1] == '1' && f[2] == '$') return "MD5-crypt";
    if (n >= 3 && f[0] == '$' && f[1] == '5' && f[2] == '$') return "SHA-256-crypt";
    if (n >= 3 && f[0] == '$' && f[1] == '6' && f[2] == '$') return "SHA-512-crypt";
    if (n >= 4 && f[0] == '$' && f[1] == '2' && (f[2] == 'a' || f[2] == 'b' || f[2] == 'x' || f[2] == 'y') && f[3] == '$') return "bcrypt";
    if (n >= 3 && f[0] == '$' && f[1] == 'y' && f[2] == '$') return "yescrypt";
    if (n >= 3 && f[0] == '$' && f[1] == '7' && f[2] == '$') return "scrypt";
    if (n >= 6 && memcmp(f, "$apr1$", 6) == 0) return "Apache-MD5";
    return "crypt";
}

/* One line; returns 1 and fills *f when it is an account entry with a password hash or an empty password. */
static int account_line(const uint8_t *d, size_t len, secret_finding_t *f) {
    const uint8_t *fld[10];
    size_t flen[10];
    size_t nf = 0, start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || d[i] == ':') {
            if (nf >= 10) return 0;
            fld[nf] = d + start; flen[nf] = i - start; nf++;
            start = i + 1;
        }
    }
    int passwd_shape = (nf == 7), shadow_shape = (nf == 9);
    if (!passwd_shape && !shadow_shape) return 0;

    size_t nl = flen[0];
    if (nl == 0 || nl > 32 || !(isalpha(fld[0][0]) || fld[0][0] == '_')) return 0;
    for (size_t i = 0; i < nl; i++) if (!(isalnum(fld[0][i]) || fld[0][i] == '_' || fld[0][i] == '.' || fld[0][i] == '-')) return 0;
    if (passwd_shape) {
        if (flen[2] == 0 || !all_digits_or_empty(fld[2], flen[2]) || flen[3] == 0 || !all_digits_or_empty(fld[3], flen[3])) return 0;
        if (flen[5] > 0 && fld[5][0] != '/') return 0;
        if (flen[6] > 0 && fld[6][0] != '/') return 0;
    } else {
        for (size_t k = 2; k < 9; k++) if (!all_digits_or_empty(fld[k], flen[k])) return 0;
    }
    char name[40];
    memcpy(name, fld[0], nl);
    name[nl] = '\0';

    const uint8_t *pw = fld[1];
    size_t pl = flen[1];
    if (pl == 0) {
        f->type = EMPTY_PASSWORD;
        f->confidence = 0.9f;
        f->severity = (strcmp(name, "root") == 0) ? SECRET_SEV_CRITICAL : SECRET_SEV_HIGH;
        snprintf(f->description, sizeof(f->description), "Account '%s' has an empty password field", name);
        snprintf(f->evidence, sizeof(f->evidence), "account=%s password_field=empty format=%s", name, shadow_shape ? "shadow" : "passwd");
        char key[48];
        snprintf(key, sizeof(key), "%s::", name);
        f->fingerprint = hash_fnv1a((const uint8_t *)key, strlen(key));
        return 1;
    }
    if (pw[0] != '$' || pl < 13) return 0;                  /* "x", "*", "!" and locked entries carry no usable hash */
    for (size_t i = 0; i < pl; i++) {
        uint8_t c = pw[i];
        if (!(isalnum(c) || c == '.' || c == '/' || c == '$' || c == '+' || c == '=' || c == ',' || c == '-')) return 0;
    }
    const char *alg = hash_algorithm(pw, pl);
    int weak = strcmp(alg, "MD5-crypt") == 0 || strcmp(alg, "Apache-MD5") == 0 || strcmp(alg, "crypt") == 0;
    f->type = PASSWORD_HASH;
    f->confidence = 0.95f;
    f->severity = weak ? SECRET_SEV_MEDIUM : SECRET_SEV_LOW;
    snprintf(f->description, sizeof(f->description), "%s password hash for account '%s'", alg, name);
    snprintf(f->evidence, sizeof(f->evidence), "account=%s algorithm=%s hash_length=%zu format=%s password_recovered=false",
             name, alg, pl, shadow_shape ? "shadow" : "passwd");
    f->fingerprint = hash_fnv1a(pw, pl);
    return 1;
}

static int cmp_secret_offset(const void *a, const void *b) {
    const secret_finding_t *x = a, *y = b;
    if (x->offset != y->offset) return x->offset < y->offset ? -1 : 1;
    return 0;
}

static void fill_context(secret_finding_t *f, const uint8_t *data, size_t size, size_t i) {
    size_t ctx_start = (i >= 32) ? (i - 32) : 0;
    size_t ctx_end = (i + 32 <= size) ? (i + 32) : size;
    size_t ctx_len = ctx_end - ctx_start;
    if (ctx_len >= sizeof(f->context)) ctx_len = sizeof(f->context) - 1;
    for (size_t c = 0; c < ctx_len; c++) {
        uint8_t byte = data[ctx_start + c];
        f->context[c] = (byte < 0x20 || byte > 0x7e) ? '.' : (char)byte;
    }
    f->context[ctx_len] = '\0';
}

int secrets_scan(const uint8_t *data, size_t size, secret_finding_t *out_findings, size_t max_findings, size_t *out_count) {
    return secrets_scan_ex(data, size, out_findings, max_findings, out_count, 0);
}

#define ACCOUNT_SCAN_MAX_SIZE ((size_t)8 * 1024 * 1024)

int secrets_scan_ex(const uint8_t *data, size_t size, secret_finding_t *out_findings, size_t max_findings, size_t *out_count, unsigned flags) {
    if (data == NULL || out_findings == NULL || out_count == NULL) return -1;
    size_t count = 0;
    int binary = (flags & SECRETS_F_BINARY) != 0 || ((flags & SECRETS_F_AUTODETECT) && looks_binary(data, size));
    int webui = (flags & SECRETS_F_WEBUI) != 0;

    /* First-byte buckets: one table lookup per input byte instead of one compare per pattern */
    uint8_t bucket[256][16];
    uint8_t nb[256];
    memset(nb, 0, sizeof(nb));
    for (size_t p = 0; p < num_patterns; p++) {
        unsigned char c = (unsigned char)patterns[p].pattern[0];
        unsigned char lo = (unsigned char)tolower(c), up = (unsigned char)toupper(c);
        if (nb[c] < 16) bucket[c][nb[c]++] = (uint8_t)p;
        if (patterns[p].case_insensitive) {
            if (lo != c && nb[lo] < 16) bucket[lo][nb[lo]++] = (uint8_t)p;
            if (up != c && up != lo && nb[up] < 16) bucket[up][nb[up]++] = (uint8_t)p;
        }
    }

    for (size_t i = 0; i < size && count < max_findings; ) {
        uint8_t b0 = data[i];
        if (nb[b0] == 0) { i++; continue; }

        int matched = 0;
        size_t match_len = 0;
        for (uint8_t bi = 0; bi < nb[b0] && !matched; bi++) {
            const secret_pattern_t *pat = &patterns[bucket[b0][bi]];
            if (size - i < pat->len) continue;
            int match = 1;
            if (pat->case_insensitive) {
                for (size_t k = 0; k < pat->len; k++)
                    if (tolower((unsigned char)data[i + k]) != tolower((unsigned char)pat->pattern[k])) { match = 0; break; }
            } else if (memcmp(data + i, pat->pattern, pat->len) != 0) {
                match = 0;
            }
            if (!match) continue;

            if (pat->text_only && (binary || webui)) continue;
            size_t after = i + pat->len;

            secret_finding_t *f = &out_findings[count];
            memset(f, 0, sizeof(*f));
            f->type = pat->type;
            f->confidence = pat->confidence;
            f->severity = pat->severity;
            snprintf(f->description, sizeof(f->description), "%s", pat->description);

            if (pat->pem_body) {
                uint64_t fp = 0;
                if (!pem_body_fp(data, size, after, &fp)) continue;
                f->fingerprint = fp;
                snprintf(f->evidence, sizeof(f->evidence), "pem_block=%.*s body=base64", (int)pat->len, pat->pattern);
            }

            if (pat->value_check) {
                size_t vs = 0;
                int quoted = 0;
                size_t vn = value_span(data, size, after, &vs, &quoted);
                if (!value_is_literal(data + vs, vn, quoted)) continue;
                f->fingerprint = hash_fnv1a(data + vs, vn);
                if (pat->special == 3) {
                    secret_type_t type = f->type;
                    classify_password(data + vs, vn, &type, &f->confidence, &f->severity,
                                      f->description, sizeof(f->description), f->evidence, sizeof(f->evidence));
                    f->type = type;
                } else {
                    snprintf(f->evidence, sizeof(f->evidence), "key=%.*s value_length=%zu", (int)pat->len - 1, pat->pattern, vn);
                }
            }

            if (pat->special == 2) {                       /* AWS access key id: AKIA + 16 of [A-Z2-7], on word boundaries */
                if (i > 0 && isalnum(data[i - 1])) continue;
                if (size - after < 16) continue;
                int ok = 1;
                for (int k = 0; k < 16; k++) {
                    uint8_t c = data[after + k];
                    if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) { ok = 0; break; }
                }
                if (!ok) continue;
                if (after + 16 < size && isalnum(data[after + 16])) continue;
                f->fingerprint = hash_fnv1a(data + i, 20);
                snprintf(f->evidence, sizeof(f->evidence), "access_key_id_length=20");
            }

            f->offset = i;
            f->source[0] = '\0';
            fill_context(f, data, size, i);
            count++;
            matched = 1;
            match_len = pat->len;
        }

        i += matched ? match_len : 1;
    }

    /* account entries (passwd/shadow style lines) in text files */
    if (!binary && size <= ACCOUNT_SCAN_MAX_SIZE) {
        size_t ls = 0;
        while (ls < size && count < max_findings) {
            const uint8_t *nlp = memchr(data + ls, '\n', size - ls);
            size_t le = nlp ? (size_t)(nlp - data) : size;
            size_t len = le - ls;
            if (len >= 12 && len <= 1024) {
                secret_finding_t *f = &out_findings[count];
                memset(f, 0, sizeof(*f));
                if (account_line(data + ls, len, f)) {
                    f->offset = ls;
                    fill_context(f, data, size, ls);
                    count++;
                }
            }
            ls = le + 1;
        }
    }

    if (count > 1) qsort(out_findings, count, sizeof(*out_findings), cmp_secret_offset);
    *out_count = count;
    return 0;
}
