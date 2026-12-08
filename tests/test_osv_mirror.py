#!/usr/bin/env python3
"""Offline regression tests for the OSV -> SQLite mirror importer."""
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYNC = ROOT / "tools" / "sync_osv_mirror.py"


class OsvMirrorTests(unittest.TestCase):
    def test_aliases_and_multiple_ecosystems_are_preserved(self):
        with tempfile.TemporaryDirectory(prefix="automata-osv-test-") as td:
            td = pathlib.Path(td)
            archive = td / "fixture.zip"
            output = td / "mirror.db"
            common = {
                "aliases": ["CVE-2025-1000", "CVE-2025-2000"],
                "summary": "Fixture advisory",
                "modified": "2025-01-01T00:00:00Z",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "references": [{"type": "ADVISORY", "url": "https://example.invalid/advisory"}],
            }
            debian = dict(common, id="GHSA-one", affected=[{
                "package": {"ecosystem": "Debian", "name": "openssl"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "1.0"}, {"fixed": "2.0"}
                ]}],
            }])
            go = dict(common, id="GHSA-two", affected=[{
                "package": {"ecosystem": "Go", "name": "openssl"},
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "1.0.0"}, {"fixed": "2.0.0"}
                ]}],
            }])
            no_cve = {
                "id": "GHSA-no-cve", "summary": "No CVE alias",
                "affected": [{"package": {"ecosystem": "Go", "name": "unrelated"},
                              "versions": ["1.2.3"]}],
            }
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("GHSA-one.json", json.dumps(debian))
                zf.writestr("GHSA-two.json", json.dumps(go))
                zf.writestr("GHSA-no-cve.json", json.dumps(no_cve))

            subprocess.run(
                [sys.executable, str(SYNC), "--archive", str(archive), "--output", str(output)],
                check=True, capture_output=True, text=True,
            )
            db = sqlite3.connect(output)
            try:
                ids = [r[0] for r in db.execute("SELECT id FROM advisories ORDER BY id")]
                self.assertEqual(ids, ["CVE-2025-1000", "CVE-2025-2000"])
                rows = db.execute(
                    "SELECT advisory_id,ecosystem,range_type FROM affected ORDER BY advisory_id,ecosystem"
                ).fetchall()
                self.assertEqual(len(rows), 4)
                self.assertEqual({r[1] for r in rows}, {"Debian", "Go"})
                self.assertEqual({r[2] for r in rows}, {"ECOSYSTEM", "SEMVER"})
                vectors = [r[0] for r in db.execute("SELECT DISTINCT cvss_vector FROM advisories")]
                self.assertEqual(vectors, ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
                self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='source_url'").fetchone()[0],
                                 "https://osv-vulnerabilities.storage.googleapis.com/all.zip")
                self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='advisory_count'").fetchone()[0], "2")
                self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='affected_range_count'").fetchone()[0], "4")
            finally:
                db.close()

    def test_existing_mirror_schema_is_migrated(self):
        with tempfile.TemporaryDirectory(prefix="automata-osv-migrate-") as td:
            td = pathlib.Path(td)
            archive = td / "fixture.zip"
            output = td / "old-mirror.db"
            db = sqlite3.connect(output)
            db.executescript("""
                CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE advisories(id TEXT PRIMARY KEY,summary TEXT NOT NULL DEFAULT '',
                    details TEXT NOT NULL DEFAULT '',severity TEXT NOT NULL DEFAULT 'UNKNOWN',
                    source TEXT NOT NULL DEFAULT 'OSV',source_url TEXT NOT NULL DEFAULT '',modified TEXT NOT NULL DEFAULT '');
                CREATE TABLE affected(advisory_id TEXT NOT NULL,ecosystem TEXT NOT NULL DEFAULT '',
                    package_name TEXT NOT NULL,range_type TEXT NOT NULL DEFAULT '',introduced TEXT NOT NULL DEFAULT '',
                    fixed TEXT NOT NULL DEFAULT '',last_affected TEXT NOT NULL DEFAULT '',exact_version TEXT NOT NULL DEFAULT '');
            """)
            db.close()
            record = {
                "id": "CVE-2025-3000", "summary": "Migration fixture",
                "affected": [{"package": {"ecosystem": "Go", "name": "fixture"},
                              "versions": ["1.0.0"]}],
            }
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("CVE-2025-3000.json", json.dumps(record))
            subprocess.run(
                [sys.executable, str(SYNC), "--archive", str(archive), "--output", str(output)],
                check=True, capture_output=True, text=True,
            )
            db = sqlite3.connect(output)
            try:
                cols = {row[1] for row in db.execute("PRAGMA table_info(advisories)")}
                self.assertIn("cvss_vector", cols)
                self.assertEqual(db.execute("SELECT count(*) FROM affected").fetchone()[0], 1)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
