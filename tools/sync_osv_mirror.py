#!/usr/bin/env python3
"""Build/update Automata's local SQLite advisory mirror from the official OSV archive.

Usage: python3 tools/sync_osv_mirror.py --output ~/.local/share/automata/vulnerabilities.db
The OSV archive is the source; this script does not contain vulnerability records.
"""
from __future__ import annotations
import argparse, datetime as dt, json, os, pathlib, sqlite3, tempfile, urllib.request, zipfile

OSV_ARCHIVE = "https://osv-vulnerabilities.storage.googleapis.com/all.zip"
SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS advisories(
 id TEXT PRIMARY KEY, summary TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '',
 severity TEXT NOT NULL DEFAULT 'UNKNOWN', cvss_vector TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'OSV',
 source_url TEXT NOT NULL DEFAULT '', modified TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS affected(
 advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
 ecosystem TEXT NOT NULL DEFAULT '', package_name TEXT NOT NULL,
 range_type TEXT NOT NULL DEFAULT '', introduced TEXT NOT NULL DEFAULT '',
 fixed TEXT NOT NULL DEFAULT '', last_affected TEXT NOT NULL DEFAULT '', exact_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_affected_ecosystem_package ON affected(ecosystem COLLATE NOCASE, package_name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_affected_advisory ON affected(advisory_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_affected_unique ON affected(
 advisory_id,ecosystem,package_name,range_type,introduced,fixed,last_affected,exact_version
);
"""

# Keep package-name normalization deliberately conservative. The package's ecosystem
# remains stored so later engine work can select ecosystem-specific version semantics.
def norm(s: str) -> str:
    return s.strip().lower().replace("_", "-")

def severity(record: dict) -> str:
    # Do not infer HIGH/CRITICAL from an unparsed vector. Preserve severity as unknown
    # until the engine has a tested CVSS parser.
    return "UNKNOWN"

def cvss_vector(record: dict) -> str:
    for item in record.get("severity", []):
        score = str(item.get("score", ""))
        if score.startswith("CVSS:"):
            return score[:127]
    return ""

def rows_for(record: dict):
    aliases = sorted(x for x in record.get("aliases", []) if x.startswith("CVE-"))
    record_id = record.get("id", "")
    advisory_ids = aliases or ([record_id] if record_id.startswith("CVE-") else [])
    if not advisory_ids:
        return []
    rows_by_id = {aid: [] for aid in advisory_ids}
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        package = norm(pkg.get("name", ""))
        ecosystem = pkg.get("ecosystem", "")
        if not package:
            continue
        for ver in affected.get("versions", []):
            for aid in advisory_ids:
                rows_by_id[aid].append((aid, ecosystem, package, "EXACT", "", "", "", str(ver)))
        for rng in affected.get("ranges", []):
            rtype = str(rng.get("type", "UNKNOWN")).upper()
            introduced = ""
            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = str(event["introduced"])
                elif "fixed" in event:
                    for aid in advisory_ids:
                        rows_by_id[aid].append((aid, ecosystem, package, rtype, introduced,
                                                 str(event["fixed"]), "", ""))
                elif "last_affected" in event:
                    for aid in advisory_ids:
                        rows_by_id[aid].append((aid, ecosystem, package, rtype, introduced,
                                                 "", str(event["last_affected"]), ""))
                elif "limit" in event:
                    for aid in advisory_ids:
                        rows_by_id[aid].append((aid, ecosystem, package, rtype, introduced,
                                                 str(event["limit"]), "", ""))
    return [(aid, rows) for aid, rows in rows_by_id.items() if rows]

def main():
    ap = argparse.ArgumentParser(description="Mirror OSV vulnerability records into Automata SQLite DB")
    ap.add_argument("--output", default=os.path.expanduser("~/.local/share/automata/vulnerabilities.db"))
    ap.add_argument("--archive", help="Use an already downloaded OSV all.zip")
    args = ap.parse_args()
    output = pathlib.Path(args.output).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if args.archive:
        archive_path = pathlib.Path(args.archive)
    else:
        fd, tmp = tempfile.mkstemp(prefix="automata-osv-", suffix=".zip")
        os.close(fd)
        archive_path = pathlib.Path(tmp)
        print(f"Downloading official OSV archive: {OSV_ARCHIVE}")
        try:
            urllib.request.urlretrieve(OSV_ARCHIVE, archive_path)
        except Exception:
            archive_path.unlink(missing_ok=True)
            raise
    stamp = dt.datetime.now(dt.timezone.utc).isoformat()
    db = sqlite3.connect(output)
    try:
        db.executescript(SCHEMA)
        # Forward-compatible migration for mirrors created before raw CVSS vectors were stored.
        advisory_columns = {row[1] for row in db.execute("PRAGMA table_info(advisories)")}
        if "cvss_vector" not in advisory_columns:
            db.execute("ALTER TABLE advisories ADD COLUMN cvss_vector TEXT NOT NULL DEFAULT ''")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN")
        db.execute("DELETE FROM affected")
        db.execute("DELETE FROM advisories")
        with zipfile.ZipFile(archive_path) as zf:
            names = [n for n in zf.namelist() if n.endswith(".json")]
            for index, name in enumerate(names, 1):
                try:
                    record = json.loads(zf.read(name))
                except (ValueError, KeyError, UnicodeDecodeError):
                    continue
                advisory_rows = rows_for(record)
                if not advisory_rows:
                    continue
                refs = record.get("references", [])
                source_url = next((r.get("url", "") for r in refs if r.get("type") == "ADVISORY"), "")
                if not source_url and refs:
                    source_url = refs[0].get("url", "")
                for aid, affected_rows in advisory_rows:
                    db.execute("""INSERT INTO advisories
                        (id,summary,details,severity,cvss_vector,source,source_url,modified)
                        VALUES(?,?,?,?,?,?,?,?)
                        ON CONFLICT(id) DO UPDATE SET
                          summary=CASE WHEN excluded.summary='' THEN advisories.summary ELSE excluded.summary END,
                          details=CASE WHEN excluded.details='' THEN advisories.details ELSE excluded.details END,
                          cvss_vector=CASE WHEN excluded.cvss_vector='' THEN advisories.cvss_vector ELSE excluded.cvss_vector END,
                          source_url=CASE WHEN excluded.source_url='' THEN advisories.source_url ELSE excluded.source_url END,
                          modified=CASE WHEN excluded.modified>advisories.modified THEN excluded.modified ELSE advisories.modified END""",
                        (aid, record.get("summary", ""), record.get("details", ""),
                         severity(record), cvss_vector(record), "OSV", source_url, record.get("modified", "")))
                    db.executemany("""INSERT OR IGNORE INTO affected
                        (advisory_id,ecosystem,package_name,range_type,introduced,fixed,last_affected,exact_version)
                        VALUES(?,?,?,?,?,?,?,?)""", affected_rows)
                if index % 20000 == 0:
                    print(f"Processed {index}/{len(names)} OSV records...")
        db.execute("CREATE INDEX IF NOT EXISTS idx_affected_advisory ON affected(advisory_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_affected_ecosystem_package ON affected(ecosystem COLLATE NOCASE, package_name COLLATE NOCASE)")
        imported = db.execute("SELECT count(*) FROM advisories").fetchone()[0]
        affected_count = db.execute("SELECT count(*) FROM affected").fetchone()[0]
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('dataset_version',?)", (f"OSV-{stamp}",))
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('source_url',?)", (OSV_ARCHIVE,))
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('synced_at',?)", (stamp,))
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('advisory_count',?)", (str(imported),))
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('affected_range_count',?)", (str(affected_count),))
        db.commit()
        print(f"Mirror updated: {output}")
        print(f"Unique CVE advisories mirrored: {imported}")
        print(f"Affected package/range records: {affected_count}")
        print(f"Sync timestamp (UTC): {stamp}")
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
        if not args.archive:
            archive_path.unlink(missing_ok=True)

if __name__ == "__main__":
    main()
