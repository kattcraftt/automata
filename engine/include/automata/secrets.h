/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#ifndef AUTOMATA_SECRETS_H
#define AUTOMATA_SECRETS_H

#include <stdint.h>
#include <stddef.h>

typedef enum {
    PRIVATE_KEY,
    CERTIFICATE,
    PASSWORD,
    API_KEY,
    SSH_KEY,
    AWS_KEY,
    GENERIC_TOKEN,
    HARDCODED_CRED,
    PASSWORD_HASH,          /* a hash, not a plaintext password; says nothing about whether it is known or reachable */
    DEFAULT_CREDENTIAL,     /* well-known default value (admin, 1234, MD5 of "password", ...) */
    PLACEHOLDER_CREDENTIAL, /* template value such as 'password' or 'username' */
    EMPTY_PASSWORD          /* account with an empty password field */
} secret_type_t;

/* Severity is the impact if the finding is real; it is independent of confidence. */
#define SECRET_SEV_INFO     0
#define SECRET_SEV_LOW      1
#define SECRET_SEV_MEDIUM   2
#define SECRET_SEV_HIGH     3
#define SECRET_SEV_CRITICAL 4
const char *secret_severity_string(int severity);   /* "info" .. "critical" */

typedef struct {
    size_t offset;
    secret_type_t type;
    char description[128];
    char context[256];
    float confidence;
    char source[256];   /* file inside an extracted tree; empty = raw image (offset is then an image offset) */
    int severity;       /* SECRET_SEV_* */
    char evidence[160]; /* e.g. "account=root algorithm=MD5-crypt"; never contains a plaintext secret */
    uint64_t fingerprint;   /* FNV-1a of the secret value (0 = none): identical copies in several files share it */
} secret_finding_t;

/* Flags for secrets_scan_ex */
#define SECRETS_F_BINARY      0x1   /* input is a compiled binary: skip keyword patterns (variable names, format strings) */
#define SECRETS_F_AUTODETECT  0x2   /* treat input as binary if it has a NUL in its first 4 KB */
#define SECRETS_F_WEBUI       0x4   /* web UI page/script or UI string table: variable names and labels, skip keyword patterns */

int secrets_scan_ex(const uint8_t *data, size_t size, secret_finding_t *out_findings, size_t max_findings, size_t *out_count, unsigned flags);

int secrets_scan(const uint8_t *data, size_t size, secret_finding_t *out_findings, size_t max_findings, size_t *out_count);
const char *secret_type_string(secret_type_t type);

#endif /* AUTOMATA_SECRETS_H */
