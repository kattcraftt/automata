#!/usr/bin/env python3
"""Validate an automata JSON report: schema (docs/report.schema.json) plus consistency checks.

Usage: validate_report.py REPORT.json [REPORT2.json ...]     (use - for stdin)
Exit status 0 when every report is valid.
"""
import json
import os
import sys

SCHEMA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "report.schema.json")


def consistency(d):
    errs = []
    ids = [f["id"] for f in d["findings"]]
    if len(ids) != len(set(ids)):
        errs.append("finding ids are not unique")
    cve_ids = {c["cve_id"] for c in d["cves"]}
    for f in d["findings"]:
        if f["related_cve"] and f["related_cve"] not in cve_ids:
            errs.append(f"{f['id']}: related_cve {f['related_cve']} is not in cves[]")
        if f["file"] is None and f["image_offset"] is None and f["category"] in ("credentials",):
            errs.append(f"{f['id']}: credential finding without a file or an image offset")
    s = d["summary"]
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in d["findings"]:
        counts[f["severity"]] += 1
    for k, v in counts.items():
        if s["findings"][k] != v:
            errs.append(f"summary.findings.{k} = {s['findings'][k]} but {v} findings have that severity")
    if s["findings"]["total"] != len(d["findings"]):
        errs.append("summary.findings.total does not match findings[]")
    if s["cves"]["total"] != len(d["cves"]):
        errs.append("summary.cves.total does not match cves[]")
    matched_states = {"VERSION_RANGE_MATCH", "NVD_CPE_RANGE_MATCH", "NVD_CPE_EXACT_MATCH"}
    matched = sum(1 for c in d["cves"] if c["match"] in matched_states)
    conditional = sum(1 for c in d["cves"] if c["match"] == "CONDITIONAL_MATCH")
    possible = sum(1 for c in d["cves"] if c["match"] == "POSSIBLE_MATCH")
    if s["cves"].get("matched_candidates") != matched:
        errs.append("summary.cves.matched_candidates does not match matched CVE entries")
    if s["cves"].get("conditional") != conditional:
        errs.append("summary.cves.conditional does not match CONDITIONAL_MATCH entries")
    if s["cves"].get("possible") != possible:
        errs.append("summary.cves.possible does not match POSSIBLE_MATCH entries")
    if s["elfs"]["total"] != len(d["elfs"]):
        errs.append("summary.elfs.total does not match elfs[]")
    if s["components"] != len(d["components"]):
        errs.append("summary.components does not match components[]")
    for sec in d["secrets"]:
        if (sec["file"] is None) == (sec["image_offset"] is None):
            errs.append("a secret must have exactly one of file (file_offset) or image_offset")
            break
    for c in d["cves"]:
        if c["match"] == "CONDITIONAL_MATCH" and not c["condition"]:
            errs.append(f"{c['cve_id']}: CONDITIONAL_MATCH without a condition")
    return errs


def validate(path, schema):
    data = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
    try:
        d = json.loads(data)
    except json.JSONDecodeError as e:
        return [f"not valid JSON: {e}"]
    errs = []
    try:
        import jsonschema
        v = jsonschema.Draft7Validator(schema)
        errs += [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message[:160]}" for e in sorted(v.iter_errors(d), key=str)[:20]]
    except ImportError:
        for key in schema["required"]:
            if key not in d:
                errs.append(f"schema: missing top-level key {key}")
        print("note: python 'jsonschema' not installed, only structural checks were run", file=sys.stderr)
    if not errs:
        errs += consistency(d)
    return errs


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    schema = json.load(open(SCHEMA, encoding="utf-8"))
    bad = 0
    for p in sys.argv[1:]:
        errs = validate(p, schema)
        if errs:
            bad += 1
            print(f"{p}: INVALID")
            for e in errs:
                print("  -", e)
        else:
            print(f"{p}: ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
