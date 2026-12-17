#!/usr/bin/env python3
"""Import NVD CVE 2.0 JSON feeds into Automata's local SQLite mirror.

NVD records are stored separately from OSV. Only simple, single-product OR
applicability statements are eligible for engine-side matching; complex AND,
negated, or nested configurations are retained but never simplified.
"""
from __future__ import annotations
import argparse, datetime as dt, json, os, pathlib, sqlite3, tempfile, urllib.request, zipfile

BASE = "https://nvd.nist.gov/feeds/json/cve/2.0"
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nvd_advisories(
 id TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'UNKNOWN',
 cvss_vector TEXT NOT NULL DEFAULT '', source_url TEXT NOT NULL DEFAULT '', published TEXT NOT NULL DEFAULT '',
 modified TEXT NOT NULL DEFAULT '') ;
CREATE TABLE IF NOT EXISTS nvd_cpe_matches(
 id INTEGER PRIMARY KEY, cve_id TEXT NOT NULL REFERENCES nvd_advisories(id) ON DELETE CASCADE,
 config_index INTEGER NOT NULL, criteria TEXT NOT NULL, part TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
 criteria_version TEXT NOT NULL DEFAULT '*', vulnerable INTEGER NOT NULL DEFAULT 0,
 version_start_including TEXT NOT NULL DEFAULT '', version_start_excluding TEXT NOT NULL DEFAULT '',
 version_end_including TEXT NOT NULL DEFAULT '', version_end_excluding TEXT NOT NULL DEFAULT '',
 simple_applicability INTEGER NOT NULL DEFAULT 0, match_criteria_id TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_nvd_cpe_product ON nvd_cpe_matches(part COLLATE NOCASE,vendor COLLATE NOCASE,product COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_nvd_cpe_cve ON nvd_cpe_matches(cve_id);
CREATE TABLE IF NOT EXISTS cpe_mappings(
 package_name TEXT NOT NULL COLLATE NOCASE, ecosystem TEXT NOT NULL COLLATE NOCASE,
 part TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
 cpe23_uri TEXT NOT NULL, mapping_source TEXT NOT NULL DEFAULT '', evidence_url TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(package_name,ecosystem,part,vendor,product));
CREATE INDEX IF NOT EXISTS idx_cpe_mapping_lookup ON cpe_mappings(package_name COLLATE NOCASE,ecosystem COLLATE NOCASE);
"""

def cpe_parts(uri: str):
    p = uri.split(":")
    if len(p) != 13 or p[0:2] != ["cpe", "2.3"]:
        return None
    return p[2], p[3], p[4], p[5]

def description(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en" and d.get("value"):
            return d["value"]
    return ""

def cvss(cve: dict):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key, []):
            data = metric.get("cvssData", {})
            vector = data.get("vectorString", "")
            if vector:
                return str(data.get("baseSeverity", "UNKNOWN")).upper(), vector
    return "UNKNOWN", ""

def flatten_configurations(cve: dict):
    """Yield CPE rows while conservatively flagging simple applicability.

    NVD configurations are Boolean trees. We only mark a row simple when its
    entire configuration is exactly one OR node with one vulnerable CPE match.
    All other rows remain mirrored for future full Boolean evaluation.
    """
    for ci, config in enumerate(cve.get("configurations", [])):
        nodes = config.get("nodes", [])
        simple = False
        if len(nodes) == 1:
            node = nodes[0]
            # A flat OR node with one or more CPE matches is safe to evaluate
            # row-by-row: any one vulnerable match makes the OR expression true.
            # AND, negated, nested, or constrained CPE trees remain preserved but
            # are not simplified by this importer.
            simple = (node.get("operator", "OR").upper() == "OR"
                      and not node.get("negate", False)
                      and len(node.get("cpeMatch", [])) >= 1
                      and not node.get("nodes"))
        def walk(node):
            for match in node.get("cpeMatch", []):
                uri = match.get("criteria", "")
                parts = cpe_parts(uri)
                if not parts:
                    continue
                part, vendor, product, version = parts
                # This engine's package mapping identifies only part/vendor/product.
                # Do not discard CPE constraints such as target hardware, target
                # software, language, edition or update when correlating packages.
                unconstrained_attributes = all(value == "*" for value in uri.split(":")[6:13])
                yield {
                    "config_index": ci, "criteria": uri, "part": part, "vendor": vendor,
                    "product": product, "criteria_version": version,
                    "vulnerable": int(bool(match.get("vulnerable", False))),
                    "version_start_including": match.get("versionStartIncluding", ""),
                    "version_start_excluding": match.get("versionStartExcluding", ""),
                    "version_end_including": match.get("versionEndIncluding", ""),
                    "version_end_excluding": match.get("versionEndExcluding", ""),
                    "simple_applicability": int(simple and unconstrained_attributes and bool(match.get("vulnerable", False))),
                    "match_criteria_id": match.get("matchCriteriaId", ""),
                }
            for child in node.get("nodes", []):
                yield from walk(child)
        for node in nodes:
            yield from walk(node)

def load_mappings(db, mapping_path: pathlib.Path):
    if not mapping_path.exists():
        return 0
    raw = json.loads(mapping_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("CPE mapping file must contain a JSON array")
    count = 0
    for item in raw:
        required = ("package_name", "ecosystem", "cpe23_uri")
        if any(not str(item.get(k, "")).strip() for k in required):
            raise ValueError(f"CPE mapping missing required fields: {item!r}")
        if not str(item.get("evidence_url", "")).strip():
            raise ValueError(f"CPE mapping requires evidence_url for traceability: {item!r}")
        parsed = cpe_parts(item["cpe23_uri"])
        if not parsed or parsed[3] not in ("*", "-"):
            raise ValueError(f"CPE mapping must use wildcard or NA version: {item['cpe23_uri']}")
        part, vendor, product, _ = parsed
        if any(x in ("*", "-") for x in (part, vendor, product)):
            raise ValueError(f"CPE mapping must identify part/vendor/product: {item['cpe23_uri']}")
        db.execute("""INSERT OR REPLACE INTO cpe_mappings
            (package_name,ecosystem,part,vendor,product,cpe23_uri,mapping_source,evidence_url)
            VALUES(?,?,?,?,?,?,?,?)""", (item["package_name"].strip(), item["ecosystem"].strip(),
            part, vendor, product, item["cpe23_uri"], item.get("mapping_source", "local-curated"),
            item.get("evidence_url", "")))
        count += 1
    return count

def import_feed(db, source):
    count = 0
    for item in source.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        if not cid.startswith("CVE-"):
            continue
        severity, vector = cvss(cve)
        url = f"https://nvd.nist.gov/vuln/detail/{cid}"
        db.execute("""INSERT OR REPLACE INTO nvd_advisories
            (id,description,severity,cvss_vector,source_url,published,modified)
            VALUES(?,?,?,?,?,?,?)""", (cid, description(cve), severity, vector, url,
            cve.get("published", ""), cve.get("lastModified", "")))
        db.execute("DELETE FROM nvd_cpe_matches WHERE cve_id=?", (cid,))
        for row in flatten_configurations(cve):
            db.execute("""INSERT INTO nvd_cpe_matches
                (cve_id,config_index,criteria,part,vendor,product,criteria_version,vulnerable,
                 version_start_including,version_start_excluding,version_end_including,version_end_excluding,
                 simple_applicability,match_criteria_id)
                VALUES(:cve_id,:config_index,:criteria,:part,:vendor,:product,:criteria_version,:vulnerable,
                 :version_start_including,:version_start_excluding,:version_end_including,:version_end_excluding,
                 :simple_applicability,:match_criteria_id)""", {"cve_id": cid, **row})
        count += 1
    return count

def import_archive(db, path: pathlib.Path) -> int:
    count = 0
    with zipfile.ZipFile(path) as archive:
        json_names = [name for name in archive.namelist() if name.endswith(".json")]
        if not json_names:
            raise ValueError(f"No JSON feed found in {path}")
        for name in json_names:
            payload = json.loads(archive.read(name))
            count += import_feed(db, payload)
    return count

def download_feed(url: str, destination: pathlib.Path, timeout: int, retries: int) -> None:
    """Download and validate a feed, retrying transient network failures.

    The destination is only replaced after a complete ZIP has been received
    and validated. A failed attempt never leaves a partial archive to import.
    """
    import shutil
    import time
    from urllib.error import HTTPError, URLError

    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Automata-Firmware-Analyzer/0.1 (NVD mirror importer)",
            "Accept": "application/zip, application/octet-stream;q=0.9, */*;q=0.8",
        },
    )
    last_error = None
    for attempt in range(retries + 1):
        try:
            partial.unlink(missing_ok=True)
            with urllib.request.urlopen(request, timeout=timeout) as response, partial.open("wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
            with zipfile.ZipFile(partial) as archive:
                bad_member = archive.testzip()
                if bad_member:
                    raise zipfile.BadZipFile(f"corrupt member: {bad_member}")
                if not any(name.endswith(".json") for name in archive.namelist()):
                    raise ValueError("downloaded ZIP contains no JSON feed")
            partial.replace(destination)
            return
        except (HTTPError, URLError, TimeoutError, ConnectionError, OSError,
                zipfile.BadZipFile, ValueError) as exc:
            if isinstance(exc, HTTPError) and exc.code not in (408, 425, 429, 500, 502, 503, 504):
                raise RuntimeError(f"NVD rejected {url} with HTTP {exc.code}: {exc.reason}") from exc
            last_error = exc
            partial.unlink(missing_ok=True)
            if attempt >= retries:
                break
            retry_after = None
            if isinstance(exc, HTTPError):
                retry_after = exc.headers.get("Retry-After")
            try:
                delay = min(60.0, float(retry_after)) if retry_after else min(60.0, 2.0 ** attempt)
            except (TypeError, ValueError):
                delay = min(60.0, 2.0 ** attempt)
            print(f"Download failed ({exc}); retrying in {delay:.0f}s "
                  f"[{attempt + 1}/{retries}]", flush=True)
            time.sleep(delay)
    raise RuntimeError(f"unable to download {url} after {retries + 1} attempts: {last_error}") from last_error


def set_metadata(db: sqlite3.Connection, key: str, value: str) -> None:
    db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)", (key, value))


def import_one_feed(db: sqlite3.Connection, feed_name: str, archive_path: pathlib.Path) -> int:
    """Import one feed atomically and record its completion for resumability."""
    db.execute("BEGIN")
    try:
        count = import_archive(db, archive_path)
        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        set_metadata(db, f"nvd_feed_{feed_name}_imported_at", stamp)
        set_metadata(db, "nvd_synced_at", stamp)
        set_metadata(db, "nvd_source_url", BASE)
        db.commit()
        return count
    except Exception:
        db.rollback()
        raise


def main():
    ap = argparse.ArgumentParser(description="Mirror NVD CVE 2.0 data into Automata SQLite DB")
    ap.add_argument("--db", default=os.path.expanduser("~/.local/share/automata/vulnerabilities.db"))
    feed_group = ap.add_mutually_exclusive_group()
    feed_group.add_argument("--year", type=int, action="append", help="Import a CVE year feed; repeatable")
    feed_group.add_argument("--all-years", action="store_true", help="Import yearly feeds from 2002 through the current year; resumes completed years")
    feed_group.add_argument("--recent", action="store_true", help="Import NVD's recent CVE feed")
    feed_group.add_argument("--modified", action="store_true", help="Import NVD's modified CVE feed")
    ap.add_argument("--archive", help="Import a local NVD JSON 2.0 ZIP fixture/feed")
    ap.add_argument("--mappings", default=str(pathlib.Path(__file__).resolve().parents[1] / "engine/data/cpe-mappings.json"))
    ap.add_argument("--timeout", type=int, default=120, help="Per-request timeout in seconds (default: 120)")
    ap.add_argument("--retries", type=int, default=5, help="Retries for transient download/ZIP errors (default: 5)")
    ap.add_argument("--force", action="store_true", help="Re-import feeds already recorded as completed")
    ap.add_argument("--cache-dir", help="Keep downloaded feed ZIPs in this directory and reuse valid cached files")
    args = ap.parse_args()
    if args.timeout <= 0 or args.retries < 0:
        ap.error("--timeout must be positive and --retries cannot be negative")

    db_path = pathlib.Path(args.db).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cache_dir = pathlib.Path(args.cache_dir).expanduser() if args.cache_dir else None
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)

    db = sqlite3.connect(db_path)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        db.executescript(SCHEMA)

        # Commit mappings independently: a later feed download failure must not
        # roll back mappings or previously imported advisory years.
        db.execute("BEGIN")
        try:
            db.execute("DELETE FROM cpe_mappings")
            mapping_count = load_mappings(db, pathlib.Path(args.mappings))
            db.commit()
        except Exception:
            db.rollback()
            raise

        if args.archive:
            archive_path = pathlib.Path(args.archive).expanduser()
            total = import_one_feed(db, "archive", archive_path)
            processed = ["archive"]
        else:
            if args.recent or args.modified:
                feed_names = ["recent" if args.recent else "modified"]
            else:
                years = (list(range(2002, dt.datetime.now(dt.timezone.utc).year + 1)) if args.all_years
                         else (args.year or [dt.datetime.now(dt.timezone.utc).year]))
                invalid = [year for year in years if year < 2002 or year > dt.datetime.now(dt.timezone.utc).year]
                if invalid:
                    ap.error(f"unsupported NVD feed year(s): {invalid}")
                feed_names = [str(year) for year in years]

            total = 0
            processed = []
            for feed_name in feed_names:
                completion_key = f"nvd_feed_{feed_name}_imported_at"
                completed = db.execute("SELECT value FROM metadata WHERE key=?", (completion_key,)).fetchone()
                if completed and not args.force and feed_name not in ("recent", "modified"):
                    print(f"Skipping {feed_name}: already imported at {completed[0]} (use --force to re-import)", flush=True)
                    continue

                url = f"{BASE}/nvdcve-2.0-{feed_name}.json.zip"
                temporary = None
                if cache_dir:
                    archive_path = cache_dir / f"nvdcve-2.0-{feed_name}.json.zip"
                    if archive_path.exists():
                        try:
                            with zipfile.ZipFile(archive_path) as cached:
                                if not any(n.endswith(".json") for n in cached.namelist()):
                                    raise zipfile.BadZipFile("cached archive has no JSON")
                                bad_member = cached.testzip()
                                if bad_member:
                                    raise zipfile.BadZipFile(f"corrupt member: {bad_member}")
                        except (OSError, zipfile.BadZipFile):
                            archive_path.unlink(missing_ok=True)
                    if not archive_path.exists():
                        print(f"Downloading {url}", flush=True)
                        download_feed(url, archive_path, args.timeout, args.retries)
                else:
                    fd, name = tempfile.mkstemp(prefix=f"automata-nvd-{feed_name}-", suffix=".zip")
                    os.close(fd)
                    archive_path = pathlib.Path(name)
                    temporary = archive_path
                    print(f"Downloading {url}", flush=True)
                    download_feed(url, archive_path, args.timeout, args.retries)

                try:
                    imported = import_one_feed(db, feed_name, archive_path)
                    total += imported
                    processed.append(feed_name)
                    print(f"Imported {feed_name}: {imported} CVE records", flush=True)
                finally:
                    if temporary:
                        temporary.unlink(missing_ok=True)

        stamp = dt.datetime.now(dt.timezone.utc).isoformat()
        db.execute("BEGIN")
        set_metadata(db, "nvd_synced_at", stamp)
        set_metadata(db, "nvd_source_url", BASE)
        set_metadata(db, "nvd_advisory_count", str(db.execute("SELECT count(*) FROM nvd_advisories").fetchone()[0]))
        set_metadata(db, "nvd_cpe_match_count", str(db.execute("SELECT count(*) FROM nvd_cpe_matches").fetchone()[0]))
        set_metadata(db, "nvd_mapping_count", str(mapping_count))
        db.commit()
        print(f"NVD records processed: {total}; feeds: {', '.join(processed) or 'none'}; mirror: {db_path}; CPE mappings: {mapping_count}")
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise
    finally:
        db.close()

if __name__ == "__main__":
    main()
