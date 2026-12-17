#!/usr/bin/env python3
"""Offline tests for NVD 2.0 import and conservative CPE applicability handling."""
import io, json, time, pathlib, sqlite3, subprocess, sys, tempfile, unittest, zipfile
from unittest import mock
import importlib.util
ROOT = pathlib.Path(__file__).resolve().parents[1]
SYNC = ROOT / "tools" / "sync_nvd_mirror.py"
SPEC = importlib.util.spec_from_file_location("sync_nvd_mirror", SYNC)
NVD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NVD)

class NvdMirrorTests(unittest.TestCase):
    def make_cve(self, cid, configurations):
        return {"cve": {"id": cid, "published": "2025-01-01T00:00:00.000",
            "lastModified": "2025-01-02T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "NVD fixture"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
            "references": [{"url": "https://nvd.nist.gov/vuln/detail/" + cid}],
            "configurations": configurations}}

    def test_imports_simple_cpe_and_preserves_complex_boolean_tree(self):
        simple = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0",
             "matchCriteriaId": "fixture-uuid"},
            {"vulnerable": True, "criteria": "cpe:2.3:o:linux:linux_kernel:2.1:*:*:*:*:*:*:*",
             "matchCriteriaId": "fixture-exact-uuid"}]}]}
        complex_cfg = {"nodes": [{"operator": "AND", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:vendor:os:*:*:*:*:*:*:*:*"}]}]}
        constrained_cfg = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:x64:*"}]}]}
        payload = {"vulnerabilities": [self.make_cve("CVE-2025-1001", [simple]),
                                        self.make_cve("CVE-2025-1002", [complex_cfg]),
                                        self.make_cve("CVE-2025-1003", [constrained_cfg])]}
        with tempfile.TemporaryDirectory(prefix="automata-nvd-test-") as td:
            td = pathlib.Path(td); archive = td / "nvd.zip"; dbpath = td / "mirror.db"
            mappings = td / "mappings.json"
            mappings.write_text(json.dumps([{"package_name": "linux", "ecosystem": "OpenWrt",
                "cpe23_uri": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                "mapping_source": "test-fixture", "evidence_url": "https://example.invalid"}]))
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("nvdcve-2.0-fixture.json", json.dumps(payload))
            subprocess.run([sys.executable, str(SYNC), "--archive", str(archive), "--db", str(dbpath),
                            "--mappings", str(mappings)], check=True, capture_output=True, text=True)
            db = sqlite3.connect(dbpath)
            try:
                self.assertEqual(db.execute("SELECT count(*) FROM nvd_advisories").fetchone()[0], 3)
                simple_rows = db.execute("SELECT simple_applicability FROM nvd_cpe_matches WHERE cve_id='CVE-2025-1001'").fetchall()
                complex_rows = db.execute("SELECT simple_applicability FROM nvd_cpe_matches WHERE cve_id='CVE-2025-1002'").fetchall()
                self.assertEqual(simple_rows, [(1,), (1,)])
                self.assertEqual(complex_rows, [(0,), (0,)])
                constrained = db.execute("SELECT simple_applicability FROM nvd_cpe_matches WHERE cve_id='CVE-2025-1003'").fetchall()
                self.assertEqual(constrained, [(0,)])
                self.assertEqual(db.execute("SELECT count(*) FROM cpe_mappings").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='nvd_advisory_count'").fetchone()[0], "3")
            finally: db.close()

    def test_rejects_invalid_or_ambiguous_cpe_mapping(self):
        with tempfile.TemporaryDirectory(prefix="automata-nvd-map-") as td:
            td = pathlib.Path(td); archive = td / "nvd.zip"; mappings = td / "map.json"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("fixture.json", json.dumps({"vulnerabilities": []}))
            mappings.write_text(json.dumps([{"package_name": "foo", "ecosystem": "OpenWrt",
                "cpe23_uri": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*", "evidence_url": "https://example.invalid"}]))
            result = subprocess.run([sys.executable, str(SYNC), "--archive", str(archive),
                "--db", str(td / "db.sqlite"), "--mappings", str(mappings)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must identify part/vendor/product", result.stderr)

    def test_download_retries_connection_reset_and_validates_zip(self):
        with tempfile.TemporaryDirectory(prefix="automata-nvd-retry-") as td:
            destination = pathlib.Path(td) / "feed.zip"
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("fixture.json", json.dumps({"vulnerabilities": []}))
            response_bytes = payload.getvalue()
            calls = []

            def flaky_urlopen(request, timeout):
                calls.append(timeout)
                if len(calls) == 1:
                    raise ConnectionResetError("simulated peer reset")
                return io.BytesIO(response_bytes)

            with mock.patch.object(NVD.urllib.request, "urlopen", side_effect=flaky_urlopen), \
                 mock.patch.object(time, "sleep", return_value=None):
                NVD.download_feed("https://example.invalid/feed.zip", destination, 17, 2)

            self.assertEqual(calls, [17, 17])
            with zipfile.ZipFile(destination) as archive:
                self.assertIn("fixture.json", archive.namelist())
            self.assertFalse(destination.with_suffix(".zip.part").exists())

    def test_download_does_not_retry_permanent_http_errors(self):
        from urllib.error import HTTPError
        with tempfile.TemporaryDirectory(prefix="automata-nvd-http-") as td:
            destination = pathlib.Path(td) / "feed.zip"
            error = HTTPError("https://example.invalid/feed.zip", 404, "Not Found", {}, None)
            with mock.patch.object(NVD.urllib.request, "urlopen", side_effect=error) as opener:
                with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
                    NVD.download_feed("https://example.invalid/feed.zip", destination, 5, 5)
                opener.assert_called_once()

    def test_successful_feed_import_is_recorded_for_resume(self):
        with tempfile.TemporaryDirectory(prefix="automata-nvd-resume-") as td:
            td = pathlib.Path(td)
            archive_path = td / "year.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("feed.json", json.dumps({"vulnerabilities": []}))
            db = sqlite3.connect(td / "mirror.db")
            try:
                db.executescript(NVD.SCHEMA)
                self.assertEqual(NVD.import_one_feed(db, "2016", archive_path), 0)
                completed = db.execute(
                    "SELECT value FROM metadata WHERE key='nvd_feed_2016_imported_at'"
                ).fetchone()
                self.assertIsNotNone(completed)
            finally:
                db.close()

if __name__ == "__main__": unittest.main()
