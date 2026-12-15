/* automata - firmware analysis engine. MIT License, Copyright (c) 2026 Josh Harnet Ravago */
#ifndef AUTOMATA_CVE_H
#define AUTOMATA_CVE_H

#include "automata/sbom.h"

#define CVE_ID_CAP 40
#define CVE_TEXT_CAP 512

typedef struct {
    char cve_id[CVE_ID_CAP];
    char component[128];
    char introduced_version[96];
    char affected_version[96];
    char fixed_version[96];
    char severity[16];
    char description[CVE_TEXT_CAP];
    char condition[96];
    char match[32];
    char matched_version[96];
    char matched_source[32];
    char matched_location[256];
    char source[32];
    char source_url[512];
    char ecosystem[64];
    char range_type[24];
    char cvss_vector[128];
    char range_start[96];
    char range_end[96];
    int range_start_inclusive;
    int range_end_inclusive;
} cve_entry_t;

/* Database selection order: explicit path, AUTOMATA_CVE_DB, then the user data directory. */
int cve_set_database_path(const char *path); /* NULL resets to environment/default path */
const char *cve_database_path(void);
const char *cve_dataset_version(void);
size_t cve_dataset_size(void);

/* A result means the mirrored advisory's version range matched. It does not prove
 * vendor-patch status, feature availability, reachability, or exploitability. */
int cve_check(const component_t *components, size_t num_components,
              cve_entry_t *out, size_t max, size_t *out_count);

#endif /* AUTOMATA_CVE_H */
