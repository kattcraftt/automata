#!/bin/sh
# End-to-end check of the report files: build a tiny firmware image, scan it twice with -r, validate the JSON
# against docs/report.schema.json and make sure two runs give identical results.
# Usage: scripts/ci_report_check.sh [path/to/automata]   (needs mksquashfs and python3)
set -eu

BIN=${1:-build/engine/automata}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/root/etc/init.d" "$WORK/root/usr/bin" "$WORK/root/usr/lib/opkg" "$WORK/root/bin"
printf 'root:$1$xyz$abcdefghijklmnopqrstuv:17000:0:99999:7:::\n' > "$WORK/root/etc/shadow"
cp "$WORK/root/etc/shadow" "$WORK/root/etc/shadow.bak"
printf "#!/bin/sh\nset network.\$1.password='password'\n" > "$WORK/root/bin/config_generate"
printf 'Package: dnsmasq\nVersion: 2.73.0\nStatus: install user installed\n\nPackage: tool\nVersion: 0.1-1\nStatus: install user installed\n' > "$WORK/root/usr/lib/opkg/status"
printf '#!/bin/sh /etc/rc.common\nstart() {\n\t/usr/bin/tool &\n}\n' > "$WORK/root/etc/init.d/tool"
cp /bin/true "$WORK/root/usr/bin/tool"       # any clean ELF will do
python3 - "$WORK/vulnerabilities.db" << 'PY'
import sqlite3, sys
p = sys.argv[1]
db = sqlite3.connect(p)
db.executescript("""
CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE advisories(id TEXT PRIMARY KEY,summary TEXT NOT NULL DEFAULT '',details TEXT NOT NULL DEFAULT '',
 severity TEXT NOT NULL DEFAULT 'UNKNOWN',cvss_vector TEXT NOT NULL DEFAULT '',source TEXT NOT NULL DEFAULT 'OSV',
 source_url TEXT NOT NULL DEFAULT '',modified TEXT NOT NULL DEFAULT '');
CREATE TABLE affected(advisory_id TEXT NOT NULL,ecosystem TEXT NOT NULL DEFAULT '',package_name TEXT NOT NULL,
 range_type TEXT NOT NULL DEFAULT '',introduced TEXT NOT NULL DEFAULT '',fixed TEXT NOT NULL DEFAULT '',
 last_affected TEXT NOT NULL DEFAULT '',exact_version TEXT NOT NULL DEFAULT '');
INSERT INTO metadata VALUES('dataset_version','ci-fixture-v1');
INSERT INTO advisories(id,summary,severity,source,source_url,cvss_vector)
VALUES('CVE-2099-99999','CI-only synthetic advisory','UNKNOWN','OSV','https://example.invalid/ci-fixture','');
INSERT INTO affected(advisory_id,ecosystem,package_name,range_type,introduced,fixed)
VALUES('CVE-2099-99999','OpenWrt','dnsmasq','SEMVER','2.0.0','2.80.0');
""")
db.commit(); db.close()
PY
mksquashfs "$WORK/root" "$WORK/t.sqfs" -comp xz -quiet -noappend > /dev/null
head -c 50000 /dev/urandom > "$WORK/fw.bin"
cat "$WORK/t.sqfs" >> "$WORK/fw.bin"

for run in 1 2; do
    rm -rf "$WORK/x" "$WORK/rep$run"
    AUTOMATA_CVE_DB="$WORK/vulnerabilities.db" "$BIN" scan "$WORK/fw.bin" -r -q -o "$WORK/x" --report-dir "$WORK/rep$run" 2> /dev/null
done

python3 "$HERE/validate_report.py" "$WORK/rep1/fw.bin.report.json" "$WORK/rep2/fw.bin.report.json"

python3 - "$WORK/rep1/fw.bin.report.json" "$WORK/rep2/fw.bin.report.json" << 'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:3])
for d in (a, b):
    d.pop("run")                                           # wall-clock time is the only non-deterministic field
if a != b:
    print("two scans of the same image gave different reports")
    sys.exit(1)
cats = {f["category"] for f in a["findings"]}
need = {"credentials", "vulnerability"}
if not need <= cats:
    print("expected finding categories missing:", need - cats)
    sys.exit(1)
shadow = [f for f in a["findings"] if f["type"] == "password_hash"]
if len(shadow) != 1 or shadow[0]["evidence"]["occurrences"] != 2:
    print("identical shadow entries should be reported once with two locations")
    sys.exit(1)
print("reports are deterministic and consistent")
PY

grep -q "Secrets and credentials (2 unique)" "$WORK/rep1/fw.bin.report.txt"
grep -q "2 occurrences" "$WORK/rep1/fw.bin.report.txt"
echo "report check passed"
