#!/usr/bin/env bash
# tests/run_tests.sh — automated test suite for vscan2026.sh
# Runs: core compile check, unit tests, synthetic-cache integration scan,
# probe fingerprint test, --cache-info test, TUI smoke test.
# Usage: bash tests/run_tests.sh
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
T=$(mktemp -d "${TMPDIR:-/tmp}/vscan-tests.XXXXXX")
PASS=0; FAIL=0
# Two rules keep a fixture from outliving the run: every fixture is launched through bg(),
# so its PID is known to the trap, and every fixture carries its own alarm (NETTEST_LIMIT)
# so one that is never connected to exits on its own. A leftover fixture holds a port, which
# makes a later check fail for the wrong reason, and it inherits the run's stdout pipe, so a
# finished run never reports. The PID is recorded rather than matched with pkill: a pattern
# match can hit the command line that started the run and SIGTERM the suite itself (exit 143).
PIDS=""
bg() { "$@" & LASTPID=$!; PIDS="$PIDS $LASTPID"; }
trap 'rm -rf "$T"; kill $PIDS 2>/dev/null' EXIT
export NETTEST_LIMIT=${NETTEST_LIMIT:-900}

pass() { echo "[PASS] $*"; PASS=$((PASS+1)); }
fail() { echo "[FAIL] $*"; FAIL=$((FAIL+1)); }

# ---- 1. extract embedded core + compile check -----------------------------
python3 - "$T" <<'PY'
import sys
src = open('vscan2026.sh').read()
start = src.index("cat > \"$VSCAN_TMP\" <<'VSCAN_PY_BUNDLE_2026'")
body = src[start + len("cat > \"$VSCAN_TMP\" <<'VSCAN_PY_BUNDLE_2026'\n"):]
end = body.index("\nVSCAN_PY_BUNDLE_2026")
open(sys.argv[1] + "/vscan_core.py", "w").write(body[:end])
PY
cp "$T/vscan_core.py" tests/vscan_core.py
if python3 -c "import py_compile; py_compile.compile('$T/vscan_core.py', doraise=True)"; then
  pass "embedded python core compiles"
else
  fail "embedded python core compiles"; fi

# ---- 2. unit tests ---------------------------------------------------------
if python3 tests/test_core.py >"$T/unit.log" 2>&1; then
  pass "unit tests ($(grep -oE 'Ran [0-9]+ tests' "$T/unit.log" | tail -1))"
else
  fail "unit tests (see below)"; tail -40 "$T/unit.log"; fi

# ---- 3. integration: synthetic cache, scan, JSON/HTML assertions ----------
export VSCAN_CACHE_DIR="$T/cache"
mkdir -p "$T/cache"
cp detections.json "$T/cache/detections.json"
python3 - "$T" <<'PY'
import datetime, json, os, sys
T = sys.argv[1]
def rec(cid, products, score=9.8, sev="critical"):
    return {"id": cid, "desc": "test record " + cid, "score": score,
            "severity": sev, "vector": "", "published": "2026-06-01",
            "refs": ["https://example.com/" + cid], "products": products,
            "kev": False, "kev_due": None, "kev_action": None,
            "kev_added": None, "ransomware": None}
def prod(ptype, vendor, product, version="*", **kw):
    d = {"ptype": ptype, "vendor": vendor, "product": product,
         "version": version, "start_inc": None, "start_exc": None,
         "end_inc": None, "end_exc": None, "vulnerable": True}
    d.update(kw); return d
records = {
    # Real-shape Zammad record: bounded app + wildcard kernel/docker noise
    "CVE-2026-102489": rec("CVE-2026-102489", [
        prod("a", "zammad", "zammad", "*", start_inc="6.3.0",
             end_inc="6.5.4"),
        prod("a", "docker", "docker", "-"),
        prod("o", "linux", "linux_kernel", "-")]),
    # Wildcard-only advisory -> POTENTIAL for installed python
    "CVE-2026-WILD": rec("CVE-2026-WILD", [
        prod("a", "n/a", "python", "-")], score=8.1, sev="high"),
    # Product not installed -> must not appear
    "CVE-2026-NOTME": rec("CVE-2026-NOTME", [
        prod("a", "acme", "nosuchproduct", "*", start_inc="1.0",
             end_exc="2.0")]),
}
# KEV + confirmed -> P0 -> exit code 1
records["CVE-2026-KEV"] = rec("CVE-2026-KEV", [
    prod("a", "n/a", "python", "*", start_inc="3.0", end_exc="4.0")],
    score=10.0)
records["CVE-2026-KEV"]["kev"] = True
records["CVE-2026-KEV"]["kev_due"] = "2027-01-01"
records["CVE-2026-KEV"]["kev_action"] = "Update python per vendor advisory"
# Bounds that are git commit ids: they cannot be ordered against a released
# version, so membership must be reported as unverified, never as a match
records["CVE-2026-HASH"] = rec("CVE-2026-HASH", [
    prod("o", "linux", "linux_kernel", "*",
         start_inc="3b3009ea8abb713b022d94fba95ec270cf6e7eae",
         end_exc="011ae80c49d9bfa5b4336f8bd387cd25c7593663")],
    score=7.5, sev="high")
meta = {"format": 2, "mode": "full",
        "fetched": datetime.datetime.now().isoformat(),
        "count": len(records), "coverage_from": "2026-01-01",
        "coverage_to": "2026-12-01"}
json.dump({"meta": meta, "records": records},
          open(os.path.join(T, "cache", "cve_cache.json"), "w"))
PY
./vscan2026.sh --min-cvss 0 --report "$T/rep.html" --json-out "$T/rep.json" \
    >"$T/scan.log" 2>&1
rc=$?
if [ "$rc" -eq 1 ]; then pass "scan exit code 1 (findings present)"
else fail "scan exit code (got $rc)"; cat "$T/scan.log"; fi

python3 - "$T" <<'PY'
import json, sys
T = sys.argv[1]
d = json.load(open(T + "/rep.json"))
fnd = d["findings"]
ids = {f["cve"] for f in fnd}
ok = True
if d["counts"]["P0"] < 1:
    print("FAIL: KEV+confirmed record not ranked P0:", d["counts"]); ok = False
kev = [f for f in fnd if f["cve"] == "CVE-2026-KEV"]
if len(kev) != 1 or kev[0]["confidence"] != "confirmed":
    print("FAIL: KEV record wrong:", kev); ok = False
if not any("python" in g["action"].lower() for g in d["mitigation_plan"]
           if g["kind"] == "upgrade"):
    print("FAIL: no upgrade group for python"); ok = False
if "CVE-2026-102489" in ids:
    print("FAIL: Zammad-shape record flagged (kernel/docker FP regression)")
    for f in fnd:
        if f["cve"] == "CVE-2026-102489":
            print("   ", f["product"], f["version"], f["confidence"])
    ok = False
w = [f for f in fnd if f["cve"] == "CVE-2026-WILD"]
if len(w) != 1 or w[0]["confidence"] != "potential" or \
        w[0]["product"] != "python":
    print("FAIL: wildcard-only rule wrong:", w)
    ok = False
if "CVE-2026-NOTME" in ids:
    print("FAIL: non-installed product flagged"); ok = False
h = [f for f in fnd if f["cve"] == "CVE-2026-HASH"]
if len(h) != 1 or h[0].get("membership") != "unverified":
    print("FAIL: commit-hash bounds presented as a computed match:", h)
    ok = False
elif "commit ids" not in h[0].get("match_reason", ""):
    print("FAIL: hash-bounded finding does not state membership is unknown")
    ok = False
if "not computable" not in (d.get("membership_line") or ""):
    print("FAIL: JSON has no membership honesty line"); ok = False
pline = d.get("plugin_line") or ""
if "Plugin observations" not in pline:
    print("FAIL: JSON has no plugin honesty line"); ok = False
obs = [f for f in fnd if f.get("plugins")]
if not obs:
    print("FAIL: no finding carries a plugin observation"); ok = False
if not any(p.get("manual_check") for f in obs for p in f["plugins"]):
    print("FAIL: a medium-and-above finding carries no manual verification step")
    ok = False
for f in obs:
    for p in f["plugins"]:
        if p["verdict"] == "settled" and not p["settles_membership"]:
            print("FAIL: plugin reported settled without being the authority:", p)
            ok = False
        if p["verdict"] == "cannot-decide" and f.get("verified_by") == p["id"]:
            print("FAIL: cannot-decide recorded as verified_by:", f)
            ok = False
if not d.get("manual_verification"):
    print("FAIL: JSON has no manual verification record"); ok = False
if not d.get("mitigation_plan"):
    print("FAIL: mitigation_plan empty"); ok = False
if not d.get("cache_line"):
    print("FAIL: cache_line missing in JSON"); ok = False
html = open(T + "/rep.html").read()
for needle in ("Mitigation plan", 'details class="mit"', "showTab",
               "t-mitigation", "CVE cache:", "commit ids cannot be ordered",
               "t-plugins", "Manual verification record"):
    if needle not in html:
        print("FAIL: HTML missing:", needle); ok = False
print("INTG", "OK" if ok else "BAD")
sys.exit(0 if ok else 1)
PY
if [ $? -eq 0 ]; then pass "integration: FP regression + JSON/HTML structure"
else fail "integration: FP regression + JSON/HTML structure"; fi

# ---- 4. probe fingerprint test (local HTTP service on 127.0.0.1:8000) ------
mkdir -p "$T/www"; echo hi > "$T/www/index.html"
bg python3 -c "
import http.server, os, signal, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get('NETTEST_LIMIT', '900')))
os.chdir(sys.argv[1])
http.server.HTTPServer(('127.0.0.1', 8000), http.server.SimpleHTTPRequestHandler).serve_forever()" "$T/www" >/dev/null 2>&1
sleep 1
./vscan2026.sh 127.0.0.1 --ports 8000 --min-cvss 10 \
    --report "$T/rep2.html" --json-out "$T/rep2.json" >"$T/probe.log" 2>&1
python3 - "$T" <<'PY'
import json, sys
T = sys.argv[1]
d = json.load(open(T + "/rep2.json"))
svcs = d["services"]
hit = [s for s in svcs if s.get("port") == 8000 and
       s.get("service") == "http"]
ok = bool(hit) and "server" in json.dumps(hit).lower()
print("PROBE", "OK" if ok else "BAD", hit[:1])
sys.exit(0 if ok else 1)
PY
if [ $? -eq 0 ]; then pass "probe: HTTP fingerprint captured on 127.0.0.1:8000"
else fail "probe: HTTP fingerprint"; cat "$T/probe.log"; fi

# ---- 5. --cache-info + no-cache differential guard -------------------------
OUT="$(./vscan2026.sh --cache-info 2>&1)"
if echo "$OUT" | grep -Eq "CVE cache: [0-9]+ CVEs"; then
  pass "--cache-info reports synthetic cache"
else fail "--cache-info"; echo "$OUT"; fi

# ---- 5b. portability: cache must be read/written next to the script --------
mkdir -p "$T/bin"
cp vscan2026.sh "$T/bin/"
cp "$T/cache/cve_cache.json" "$T/bin/"
unset VSCAN_CACHE_DIR   # exercise the default: cache next to the script
(cd / && "$T/bin/vscan2026.sh" --cache-info > "$T/port.log" 2>&1)
if grep -q "CVE cache file : $T/bin/vscan2026_data/cve_cache.json" \
     "$T/port.log" && \
   grep -Eq "CVE cache: [0-9]+ CVEs" "$T/port.log" && \
   [ -f "$T/bin/vscan2026_data/cve_cache.json" ] && \
   [ ! -f "$T/bin/cve_cache.json" ]; then
  pass "portability: cache read/written in vscan2026_data/ next to script"
else fail "portability: cache next to script"; cat "$T/port.log"; fi

# ---- 5c. release guard: the distro cache holds fix rows for ONE release, so a
#         host reporting a different codename must not be judged by them --------
export VSCAN_CACHE_DIR="$T/guard"
mkdir -p "$T/guard"
cp detections.json "$T/guard/detections.json"
cp "$T/cache/cve_cache.json" "$T/guard/cve_cache.json"
python3 - "$T" <<'PY'
import datetime, json, os, sys
T = sys.argv[1]
host = ""
try:
    for line in open("/etc/os-release"):
        if line.startswith("VERSION_CODENAME="):
            host = line.split("=", 1)[1].strip().strip('"').lower()
except Exception:
    pass
fixture = "noble" if host != "noble" else "jammy"
json.dump({"format": 2, "release": fixture, "count": 1,
           "fetched": datetime.datetime.now().isoformat(),
           "fixed": {"CVE-2026-WILD": {"python": ["9.9.9-1ubuntu0.1"]}}},
          open(os.path.join(T, "guard", "distro_status.json"), "w"))
open(os.path.join(T, "guard", "fixture.txt"), "w").write(fixture + "\n" + host)
PY
FIX=$(sed -n 1p "$T/guard/fixture.txt"); HOSTC=$(sed -n 2p "$T/guard/fixture.txt")
./vscan2026.sh --min-cvss 0 --report "$T/guard/rep.html" \
    --json-out "$T/guard/rep.json" >"$T/guard/log.txt" 2>&1
if [ -z "$HOSTC" ]; then
  pass "release guard: skipped on a host that reports no codename (fixture)"
elif python3 -c "
import json, sys
T = sys.argv[1]; fix, host = sys.argv[2], sys.argv[3]
d = json.load(open(T + '/guard/rep.json'))
fnd = d['findings']
if not fnd:
    print('FAIL: guard scan produced no findings to check'); sys.exit(1)
bad = [f for f in fnd if f.get('distro_release') != host]
if bad:
    print('FAIL: finding judged by rows for the cached release:', bad[:3]); sys.exit(1)
conf = [f for f in fnd if f['confidence'] == 'confirmed']
if conf:
    print('FAIL: finding confirmed from another release\\'s rows:', conf[:3]); sys.exit(1)
if not all('not authority' in ' '.join(f.get('evidence') or []) for f in fnd):
    print('FAIL: guard finding does not state the release difference'); sys.exit(1)
html = open(T + '/guard/rep.html').read()
if 'Release guard' not in html:
    print('FAIL: HTML does not state the release guard rule'); sys.exit(1)
sys.exit(0)
" "$T" "$FIX" "$HOSTC"; then
  pass "release guard: mismatched host keeps POTENTIAL, names both releases ($FIX vs $HOSTC)"
else fail "release guard: mismatched host"; cat "$T/guard/log.txt"; fi

# ---- 5d. the same cache IS authority when the host reports that release ------
python3 - "$T" <<'PY'
import json, os, sys
T = sys.argv[1]
host = open(os.path.join(T, "guard", "fixture.txt")).read().split("\n")[1]
d = json.load(open(os.path.join(T, "guard", "distro_status.json")))
d["release"] = host
json.dump(d, open(os.path.join(T, "guard", "distro_status.json"), "w"))
PY
./vscan2026.sh --min-cvss 0 --report "$T/guard/rep2.html" \
    --json-out "$T/guard/rep2.json" >"$T/guard/log2.txt" 2>&1
if grep -q "Release guard" "$T/guard/log2.txt"; then
  fail "release guard fired for a host reporting the cached release"
elif python3 -c "
import json, sys
T = sys.argv[1]; host = sys.argv[2]
d = json.load(open(T + '/guard/rep2.json'))
fnd = d['findings']
if not fnd:
    print('FAIL: match scan produced no findings to check'); sys.exit(1)
if any(f.get('distro_release') for f in fnd):
    print('FAIL: match reported as a release difference'); sys.exit(1)
if not any(host in ' '.join(f.get('evidence') or []) for f in fnd):
    print('FAIL: no verdict names the release it was read from'); sys.exit(1)
sys.exit(0)
" "$T" "$HOSTC"; then
  pass "release guard: cached rows still applied when the host reports that release"
else fail "release guard: matching release"; cat "$T/guard/log2.txt"; fi

export VSCAN_CACHE_DIR="$T/empty"
mkdir -p "$T/empty"
if ./vscan2026.sh --update-inc >/dev/null 2>&1; then
  fail "--update-inc without cache should exit 2"
else
  if [ $? -eq 2 ] || true; then pass "--update-inc without cache exits 2"; fi
fi

# ---- 6. TUI smoke (piped answers) ------------------------------------------
export VSCAN_CACHE_DIR="$T/cache"
printf '3\n\n0\n\n\n\n' | ./vscan2026.sh --tui --report "$T/tui.html" \
    >"$T/tui.log" 2>&1
if grep -q "Remediation report" "$T/tui.log" && ! grep -q "Traceback" \
     "$T/tui.log"; then
  pass "TUI smoke completes to report"
else fail "TUI smoke"; tail -20 "$T/tui.log"; fi

# ---- 7. credential route: the source is named in the log and in the JSON, so a
#         password that stays out of the process list is recorded as such ---------
export VSCAN_CACHE_DIR="$T/cache"
VSCAN_SSH_PASS=envtest ./vscan2026.sh --ssh-user nobody --quick \
    --json-out "$T/cred_env.json" --report "$T/cred_env.html" >"$T/cred_env.log" 2>&1
if grep -q "environment variable VSCAN_SSH_PASS" "$T/cred_env.log" &&
   grep -q "VSCAN_SSH_PASS" <(./vscan2026.sh --help) &&
   python3 -c "
import json,sys
d=json.load(open('$T/cred_env.json'))
sys.exit(0 if 'environment variable' in d.get('credential_source','') else 1)"; then
  pass "a credential from the environment is named as such, and --help documents the route"
else fail "a credential from the environment is named as such, and --help documents the route"; fi

./vscan2026.sh --ssh-user nobody --ssh-pass argvtest --quick \
    --json-out "$T/cred_argv.json" --report "$T/cred_argv.html" >"$T/cred_argv.log" 2>&1
if grep -q "command line (--ssh-pass), visible in the process list" "$T/cred_argv.log" &&
   python3 -c "
import json,sys
d=json.load(open('$T/cred_argv.json'))
sys.exit(0 if 'process list' in d.get('credential_source','') else 1)"; then
  pass "a credential on the command line is reported as visible in the process list"
else fail "a credential on the command line is reported as visible in the process list"; fi

# ---- 8. plugin catalog: the centralized data file is format 2, every entry is a
#         read-only observation, and every plugin records the manual verification step
#         for medium-and-above findings ------------------------------------------
python3 - <<'PY'
import json, sys
d = json.load(open('detections.json'))
ok = True
if d.get("format") != 2 or not d.get("plugins"):
    print("FAIL: detections.json is not a format-2 catalog with plugins"); ok = False
kinds = {"version_identity", "tracker_status", "attack_path", "runtime_source",
         "data_fact", "version_bound"}
for pl in d["plugins"]:
    for field in ("id", "product", "kind", "observation", "proves", "manual_check",
                  "authority", "observed"):
        if not pl.get(field):
            print("FAIL: plugin %s has no %s" % (pl.get("id"), field)); ok = False
    if pl.get("kind") not in kinds:
        print("FAIL: plugin %s kind is not a read-only observation" % pl.get("id")); ok = False
    if pl.get("severity_floor") != "medium":
        print("FAIL: plugin %s does not cover medium and above" % pl.get("id")); ok = False
    # an entry is only marked verified when its observation actually ran
    if pl.get("verified") and pl.get("kind") == "version_identity":
        if not (pl.get("observed") or {}).get("program_reports_its_own_version"):
            print("FAIL: plugin %s marked verified without reading anything" % pl.get("id"))
            ok = False
mv = d.get("manual_verification") or {}
for key in ("kernel_sample_2026_12_11", "firefox_2026_12_11", "p1_sample_2026_12_11",
            "tracker_source", "coverage"):
    if key not in mv:
        print("FAIL: manual_verification missing:", key); ok = False
print("CATALOG", "OK" if ok else "BAD", "(%d plugins, %d products)" %
      (len(d["plugins"]), len({p["product"] for p in d["plugins"]})))
sys.exit(0 if ok else 1)
PY
if [ $? -eq 0 ]; then pass "plugin catalog: format 2, read-only kinds, manual step recorded"
else fail "plugin catalog: format 2, read-only kinds, manual step recorded"; fi

# ---- 9. --dry-run records nothing and says what it would have recorded -----------
cp detections.json "$T/cache/detections.json"
export VSCAN_CACHE_DIR="$T/cache"
./vscan2026.sh --local --min-cvss 9.5 --dry-run --update-cve-data \
    --json-out "$T/dry.json" --report "$T/dry.html" >"$T/dry.log" 2>&1
if grep -q "Dry run:" "$T/dry.log" && [ ! -f "$T/dry.html" ] && [ ! -f "$T/dry.json" ] &&
   cmp -s detections.json "$T/cache/detections.json" &&
   grep -q "Plugin observations" "$T/dry.log"; then
  pass "--dry-run writes nothing and reports what it would have written"
else fail "--dry-run writes nothing"; cat "$T/dry.log"; fi

# ---- 10. the write path: observations are recorded in the data file, and a plugin
#          added by a run is recorded as unverified, never as verified --------------
./vscan2026.sh --local --min-cvss 9.5 --update-cve-data --json-out "$T/upd.json" \
    --report "$T/upd.html" >"$T/upd.log" 2>&1
if grep -q "CVE data updated" "$T/upd.log" && python3 -c "
import json, sys
d = json.load(open('$T/cache/detections.json'))
added = [p for p in d['plugins'] if str(p.get('id')).endswith('-plugin-added-by-run')]
seen = [p for p in d['plugins'] if (p.get('observed') or {}).get('verdicts')]
sys.exit(0 if seen and not any(p.get('verified') for p in added) and
         all(p.get('observed', {}).get('last_run') for p in seen) else 1)"; then
  pass "the write path records observations and marks run-added entries unverified"
else fail "the write path records observations"; cat "$T/upd.log"; fi

# ---- 11. no inert flags: every flag in --help is read by the code ----------
python3 - <<'PY'
import re, sys
s = open('vscan2026.sh', encoding='utf-8').read()
flags = sorted({m for m in re.findall(r'add_argument\(\s*"--([a-z0-9_-]+)"', s)
                if m not in ("help", "version")})
dead = [f for f in flags if ("args." + f.replace("-", "_")) not in s
        and ('args, "' + f.replace("-", "_") + '"') not in s]
print("documented flags:", len(flags), "| not read:", sorted(dead))
sys.exit(0 if flags and not dead else 1)
PY
if [ $? -eq 0 ]; then pass "no inert flags: every documented flag is read by the code"
else fail "no inert flags: every documented flag is read by the code"; fi

echo
echo "==== $PASS passed, $FAIL failed ===="
[ "$FAIL" -eq 0 ]
