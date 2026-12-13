#!/usr/bin/env bash
# =============================================================================
# vscan2026.sh — single-file defensive vulnerability scanner (all-years CVEs)
#
# Audience : blue / purple teams, pentesters who must not break production.
# Behavior : READ-ONLY. Version/config-based detection + benign, read-only
#            protocol probes. No payloads, no weaponization, no state changes.
#
# CVE data lives in cache files stored NEXT TO THIS SCRIPT (portable):
#   cve_cache.json + kev.json in the script's own folder.
#   ./vscan2026.sh --update        # full (re)fetch of the CVE dataset
#   ./vscan2026.sh --update-inc    # differential: new/changed CVEs since the
#                                  #   last cache pull (fast, recommended)
#   ./vscan2026.sh --cache-info    # show cache age/coverage, update advice
#   ./vscan2026.sh --update-cve-data        # record what the read-only observation
#                                           #   plugins saw into detections.json
#   ./vscan2026.sh --dry-run --update-cve-data   # show that, write nothing
# Override the location with VSCAN_CACHE_DIR=/some/dir if needed.
#
# Usage:
#   ./vscan2026.sh                      # scan the local host
#   ./vscan2026.sh 198.51.110.5          # scan a remote host (network probes)
#   ./vscan2026.sh --tui                # interactive walkthrough
#   ./vscan2026.sh 198.51.110.5 --ssh-user ops --ssh-pass 'secret'
#   ./vscan2026.sh --min-cvss 7 --report /tmp/r.html
#
# Requirements: bash + python3 (stdlib only). Optional: ssh, sshpass (password
#               SSH), nmap (deeper service fingerprinting), curl (not required).
# Env:          NVD_API_KEY (optional, raises NVD rate limits)
#               VSCAN_SSH_PASS (optional SSH password, kept out of the process
#               list; --ssh-pass still works and is then reported as such)
# =============================================================================
set -uo pipefail

# Resolve the script's own directory so the cache stays portable (next to
# the script), even when invoked via PATH/symlink from another cwd.
VSCAN_SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
VSCAN_SCRIPT_DIR="$(cd "$(dirname "$VSCAN_SELF")" && pwd)"
export VSCAN_SCRIPT_DIR

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required but was not found in PATH." >&2
  exit 2
fi

VSCAN_TMP=$(mktemp "${TMPDIR:-/tmp}/vscan2026.XXXXXX.py") || exit 2
cat > "$VSCAN_TMP" <<'VSCAN_PY_BUNDLE_2026'
# -*- coding: utf-8 -*-
"""
vscan2026 — defensive vulnerability scanner core (embedded in vscan2026.sh)

Focus: vulnerabilities published in 2026, matched against:
  - local host inventory (packages, kernel, server software)          [confirmed]
  - remote host service fingerprints / banners (read-only probes)     [verified]
  - optional authenticated remote scan over SSH                       [confirmed]
Data sources: NVD API 2.0 (published 2026, cached) + CISA KEV + bundled
EOL/lifecycle seed rules for offline bootstrap.
"""
import argparse
import concurrent.futures as _cf
import functools as _fnx
import gzip as _gzip
import threading as _threading
import datetime as _dt
import html as _html
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error as _uerr
import urllib.request as _ureq

APP_NAME = "vscan2026"
APP_VER = "2.4.1"
# Cache lives in a folder NEXT TO THE SCRIPT (portable): vscan2026_data/.
# It now holds 3 files (cve_cache.json, kev.json, distro_status.json), so a
# folder is used per the project's portability rule. VSCAN_CACHE_DIR
# overrides (used by tests / read-only script dirs).
def _default_cache_dir():
    sdir = os.environ.get("VSCAN_SCRIPT_DIR")
    if sdir and os.path.isdir(sdir):
        return os.path.join(sdir, "vscan2026_data")
    return os.path.join(os.getcwd(), "vscan2026_data")

CACHE_DIR = os.environ.get("VSCAN_CACHE_DIR") or _default_cache_dir()
CVE_CACHE = os.path.join(CACHE_DIR, "cve_cache.json")
DISTRO_CACHE = os.path.join(CACHE_DIR, "distro_status.json")
DETECTIONS_FILE = os.path.join(
    os.environ.get("VSCAN_CACHE_DIR") and CACHE_DIR or
    (os.path.dirname(CACHE_DIR)), "detections.json")
# Legacy (v1/v2.1) cache migration. Home-dir copies are only considered
# when the cache location is the default — an explicit VSCAN_CACHE_DIR
# means "use exactly this dir, no fallbacks".
LEGACY_CACHES = [os.path.join(CACHE_DIR, "nvd_2026.json")]
LEGACY_DIRS = []
if not os.environ.get("VSCAN_CACHE_DIR"):
    LEGACY_DIRS = [os.path.dirname(CACHE_DIR),  # v2.1: files beside script
                   os.path.join(os.path.expanduser("~"), ".cache", APP_NAME)]
for d in LEGACY_DIRS:
    LEGACY_CACHES.append(os.path.join(d, "nvd_2026.json"))
    LEGACY_CACHES.append(os.path.join(d, "cve_cache.json"))
KEV_CACHE = os.path.join(CACHE_DIR, "kev.json")
KEV_LEGACIES = []
if not os.environ.get("VSCAN_CACHE_DIR"):
    for d in LEGACY_DIRS:
        KEV_LEGACIES.append(os.path.join(d, "kev.json"))
CACHE_WARN_AGE_DAYS = 14

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
UA = "%s/%s (defensive scanner; read-only probes)" % (APP_NAME, APP_VER)

COLOR = True
VERBOSE = 0
QUIET = False
OUT_DIR = "."

# ---------------------------------------------------------------- logging ---
def _c(txt, code):
    if COLOR:
        return "\033[" + code + "m" + txt + "\033[0m"
    return txt

def info(msg):
    if not QUIET:
        sys.stdout.write(_c("[*] ", "36") + msg + "\n")
        sys.stdout.flush()

def ok(msg):
    if not QUIET:
        sys.stdout.write(_c("[+] ", "32") + msg + "\n")
        sys.stdout.flush()

def warn(msg):
    sys.stdout.write(_c("[!] ", "33") + msg + "\n")
    sys.stdout.flush()

def err(msg):
    sys.stdout.write(_c("[x] ", "31") + msg + "\n")
    sys.stdout.flush()

def vlog(msg):
    if VERBOSE >= 1 and not QUIET:
        sys.stdout.write(_c("[v] ", "90") + msg + "\n")
        sys.stdout.flush()

def section(title):
    if QUIET:
        return
    sys.stdout.write("\n" + _c("=" * 70, "90") + "\n")
    sys.stdout.write(_c(" " + title, "1;36") + "\n")
    sys.stdout.write(_c("=" * 70, "90") + "\n")
    sys.stdout.flush()

def die(msg, code=2):
    err(msg)
    sys.exit(code)

def run_cmd(cmd, timeout=25, stdin_data=None):
    """Run a command safely (list argv, no shell). Returns (rc, out, err)."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           input=stdin_data, timeout=timeout, text=True,
                           errors="replace")
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except FileNotFoundError:
        return 127, "", ""
    except subprocess.TimeoutExpired:
        return 124, "", ""
    except Exception as e:  # pragma: no cover
        return 126, "", str(e)

def have_cmd(name):
    return shutil.which(name) is not None

# ---------------------------------------------------- version comparison ----
def _vtok(v):
    return [t for t in re.split(r"[._\-+~#:]", str(v).strip()) if t != ""]

def _tv(t):
    m = re.match(r"^(\d+)([A-Za-z].*)?$", t)
    if m:
        return (int(m.group(1)), (m.group(2) or "").lower())
    return (-1, t.lower())

def _patch_suffix(s):
    return bool(re.match(r"^p\d+", s or ""))

COMMIT_HASH = re.compile(r"^[0-9a-f]{7,40}$")

def is_commit_hash(s):
    """Advisory bounds for the kernel are frequently git commit ids. A commit
    id has no ordering relationship with a released version, so it cannot
    decide whether an installed version sits inside a range."""
    return bool(COMMIT_HASH.match(str(s or "").strip()))

def _epoch_of(v):
    m = re.match(r"^(\d+):", str(v).strip())
    return int(m.group(1)) if m else None

def _strip_epoch(v):
    m = re.match(r"^(\d+):", str(v).strip())
    return str(v).strip()[m.end():] if m else str(v).strip()

def looks_like_version(v):
    """True when the string is an actual version, not packaging metadata.
    Ubuntu's firefox snap shim version '1:1snap1-0ubuntu9.1' is a package
    string: ordering it against upstream Firefox fix versions is meaningless,
    so it must not be treated as a version."""
    s = str(v or "").strip()
    if not s or is_commit_hash(s):
        return False
    first = re.split(r"[._\-+~#:]", _strip_epoch(s))[0]
    return first.isdigit()

def dpkg_cmp(a, b):
    """dpkg version order: epoch first (a missing epoch is 0), then the version
    string. Use this for distro fix comparisons (USN/tracker fix version vs
    installed package), where both sides are package versions."""
    ea, eb = _epoch_of(a) or 0, _epoch_of(b) or 0
    if ea != eb:
        return -1 if ea < eb else 1
    return vcmp(_strip_epoch(a), _strip_epoch(b))

def vcmp(a, b):
    """Compare dotted-ish versions. Returns -1, 0 or 1. An epoch is packaging
    metadata: when only one side carries one (the other is an upstream
    advisory version), it is dropped, so upstream ranges compare upstream
    versions; when both sides are package versions the epoch decides."""
    ea, eb = _epoch_of(a), _epoch_of(b)
    if ea is not None and eb is not None and ea != eb:
        return -1 if ea < eb else 1
    a, b = _strip_epoch(a), _strip_epoch(b)
    ta, tb = [_tv(x) for x in _vtok(a)], [_tv(x) for x in _vtok(b)]
    i = 0
    while True:
        xa = ta[i] if i < len(ta) else None
        xb = tb[i] if i < len(tb) else None
        if xa is None and xb is None:
            return 0
        if xa is None:
            return -1
        if xb is None:
            return 1
        if xa[0] != xb[0]:
            return -1 if xa[0] < xb[0] else 1
        if xa[1] != xb[1]:
            # letter suffixes: "p<N>" = patch/post-release (greater);
            # "rc"/"alpha"/"beta"/etc = pre-release (lesser)
            if xa[1] == "":
                return -1 if _patch_suffix(xb[1]) else 1
            if xb[1] == "":
                return 1 if _patch_suffix(xa[1]) else -1
            if xa[1] > xb[1]:
                return 1
            return -1
        i += 1
        if i > 40:
            return 0

def _concrete_match(ver, concrete):
    """Exact or boundary-aware prefix match: '9.6' matches '9.6p1' and
    '9.6.1' but NOT '9.65' (next char must be a separator/letter)."""
    if vcmp(ver, concrete) == 0:
        return True
    if not ver.startswith(concrete):
        return False
    nxt = ver[len(concrete):len(concrete) + 1]
    return nxt != "" and not nxt.isdigit()

def version_in_range(ver, start_inc=None, start_exc=None,
                     end_inc=None, end_exc=None, concrete=None):
    """True/False when range membership can be computed, None when it cannot
    (commit-hash bounds compared against a version string, or a version that
    is not a version). Callers must not present None as a match."""
    try:
        if concrete and concrete not in ("*", "-", ""):
            if is_commit_hash(concrete) or not looks_like_version(ver):
                return None
            return _concrete_match(ver, concrete)
        bounds = [b for b in (start_inc, start_exc, end_inc, end_exc) if b]
        if any(is_commit_hash(b) for b in bounds) and not is_commit_hash(ver):
            return None      # commit ids have no order vs a released version
        if not looks_like_version(ver):
            return None
        if start_inc and vcmp(ver, start_inc) < 0:
            return False
        if start_exc and vcmp(ver, start_exc) <= 0:
            return False
        if end_inc and vcmp(ver, end_inc) > 0:
            return False
        if end_exc and vcmp(ver, end_exc) >= 0:
            return False
        return True
    except Exception:
        return None    # unparsable -> reported as unverified, not as a match

def membership_line(findings, dropped=0):
    """Honest statement of how many findings rest on bounds that cannot be
    ordered against the installed version (git commit ids), or on an installed
    string that is not a version."""
    n = [f for f in findings if f.get("membership") == "unverified"]
    cached = sum(1 for f in n if any("tracker cache" in e
                                     for e in f.get("evidence") or []))
    if not n and not dropped:
        return None
    return ("Membership not computable for %d findings (advisory bounds are git "
            "commit ids, or the installed string is not a version): %d dropped "
            "by a cached distro verdict, %d carry a cached distro verdict, %d "
            "have no authoritative verdict at all"
            % (len(n) + dropped, dropped, cached, len(n) - cached))

# ------------------------------------------------------- product matching ---
PRODUCT_ALIASES = {
    "httpd": "apache_httpd", "apache": "apache_httpd", "apache2": "apache_httpd",
    "http_server": "apache_httpd", "apache_http_server": "apache_httpd",
    "ssh": "openssh", "open_ssh": "openssh", "openssh_portable": "openssh",
    "kernel": "linux_kernel", "linux": "linux_kernel",
    "postgres": "postgresql", "pgsql": "postgresql",
    "mysqld": "mysql", "mysql_server": "mysql",
    "mariadbd": "mariadb", "mariadb_server": "mariadb",
    "node": "nodejs", "node_js": "nodejs",
    "redis_server": "redis",
    "docker_engine": "docker", "docker_ce": "docker", "moby": "docker",
    "container_d": "containerd",
    "gnu_c_library": "glibc", "libc": "glibc", "libc6": "glibc",
    "smb": "samba", "samba4": "samba",
    "python3": "python", "python2": "python",
    "java": "openjdk", "jre": "openjdk", "jdk": "openjdk",
    "apache_tomcat": "tomcat", "catalina": "tomcat",
    "apache_log4j": "log4j", "log4j_core": "log4j",
    "gitlab_ce": "gitlab", "gitlab_ee": "gitlab",
    "libssl": "openssl", "openssl3": "openssl",
    "libgnutls": "gnutls", "libssh2": "libssh2",
    "zlib1g": "zlib", "libexpat": "expat", "libexpat1": "expat",
    "xmlsoft_libxml2": "libxml2", "sqlite_3": "sqlite", "sqlite3": "sqlite",
    "bind9": "bind", "named": "bind", "isc_bind": "bind",
    "policykit_1": "polkit", "pkexec": "polkit",
    "pure_ftpd": "pure_ftpd", "pureftpd": "pure_ftpd",
    "exim4": "exim", "msftpoled": "microsoft_ftp",
    "microsoft_iis": "internet_information_server",
    "iis": "internet_information_server",
    "windows_10": "windows_10", "windows_11": "windows_11",
    "windows_server_2016": "windows_server_2016",
    "windows_server_2019": "windows_server_2019",
    "windows_server_2022": "windows_server_2022",
    "windows_server_2025": "windows_server_2025",
    "ubuntu_linux": "ubuntu_linux", "debian_linux": "debian_linux",
    "enterprise_linux": "rhel", "redhat_enterprise_linux": "rhel",
    "rocky_linux": "rocky_linux", "almalinux": "rocky_linux",
    "oracle_linux": "ol", "fedora": "fedora", "suse_linux": "suse",
    "opensuse": "suse", "alpine_linux": "alpine",
}
OS_CPE_PRODUCTS = set()   # filled right after OS_CPE below
OS_CPE = {  # distro -> list of (cpe_vendor, cpe_product) tuples
    "ubuntu": [("canonical", "ubuntu_linux")],
    "debian": [("debian", "debian_linux")],
    "rhel": [("redhat", "enterprise_linux")],
    "rocky": [("rocky", "rocky_linux")],
    "alma": [("almalinux", "almalinux")],
    "ol": [("oracle", "oracle_linux")],
    "fedora": [("redhat", "fedora")],
    "suse": [("suse", "suse_linux")],
    "opensuse": [("suse", "opensuse")],
    "alpine": [("alpine", "alpine_linux")],
    "kali": [("kali", "kali_linux")],
}
for _d, _vs in OS_CPE.items():
    for _v, _p in _vs:
        OS_CPE_PRODUCTS.add(_p)
KERNEL_PRODUCTS = ("linux_kernel",)

def norm_product(name):
    n = re.sub(r"[^0-9a-z]+", "_", (name or "").strip().lower())
    n = re.sub(r"_+", "_", n).strip("_")
    if not n:
        return ""
    if n in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[n]
    return n

# ----------------------------------------------------------- default ports --
PORT_HANDLERS = {
    21: "banner", 22: "ssh", 23: "banner", 25: "banner", 53: "none",
    80: "http", 110: "banner", 111: "none", 143: "banner", 443: "https",
    445: "none", 465: "banner", 587: "banner", 631: "http", 993: "banner",
    995: "banner", 1433: "none", 2049: "none", 2375: "http", 2376: "https",
    2377: "none", 3306: "mysql", 3389: "none", 5432: "none", 5900: "banner",
    6379: "redis", 8000: "http", 8080: "http", 8443: "https", 8888: "http",
    9000: "http", 9090: "http", 9200: "http", 11211: "none", 27017: "none",
    5985: "http", 6443: "https", 8888: "http", 9001: "none",
}
DEFAULT_PORTS = sorted(PORT_HANDLERS.keys())
# =========================================================== data feeds =====
def http_get(url, timeout=30, headers=None):
    hdr = {"User-Agent": UA, "Accept": "application/json, text/*, */*"}
    if headers:
        hdr.update(headers)
    req = _ureq.Request(url, headers=hdr)
    with _ureq.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return data

def load_cache(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:
        return None

def save_cache(path, obj):
    try:
        if not os.path.isdir(CACHE_DIR):
            os.makedirs(CACHE_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        os.replace(tmp, path)
        return True
    except Exception as e:
        warn("could not write cache %s: %s" % (path, e))
        warn("hint: the cache lives next to the script; if that path is "
             "not writable, set VSCAN_CACHE_DIR=/writable/dir")
        return False

def cache_age(path):
    try:
        return time.time() - os.path.getmtime(path)
    except OSError:
        return 1e18

def _iso(d):
    """NVD API date param for a date (the '+' must be percent-encoded)."""
    return "%sT00:00:00.000%%2B00:00" % d.isoformat()

def _nvd_get(params, start_index, key, label):
    """One NVD API page request with retry/backoff. Returns JSON or None."""
    q = (params + "&" if params else "") + \
        "resultsPerPage=2000&startIndex=%d" % start_index
    url = NVD_API + "?" + q
    tries = 0
    while True:
        headers = {"apiKey": key} if key else None
        try:
            raw = http_get(url, timeout=60, headers=headers)
            tries = 0
        except _uerr.HTTPError as e:
            if e.code in (403, 429, 408) and tries < 4:
                tries += 1
                warn("NVD HTTP %d (%s); backing off..." % (e.code, label))
                time.sleep(12)
                continue
            warn("NVD HTTP error %d (%s)" % (e.code, label))
            return None
        except Exception as e:
            if tries < 3:
                tries += 1
                time.sleep(6)
                continue
            warn("NVD fetch failed (%s): %s" % (label, e))
            return None
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception as e:
            warn("NVD JSON parse failed (%s): %s" % (label, e))
            return None

def _fetch_pages(params, key, stats, label):
    """Fetch all pages matching the base params. Returns raw item list."""
    items, start_index = [], 0
    while True:
        js = _nvd_get(params, start_index, key, label)
        if js is None:
            break
        total = js.get("totalResults", 0)
        batch = js.get("vulnerabilities", []) or []
        items.extend(batch)
        stats["pages"] += 1
        stats["got"] = len(items)
        stats["total"] = total
        info("  NVD %s: %d / %d fetched" % (label, len(items), total))
        start_index += len(batch)
        if not batch or start_index >= total:
            break
        if not key:
            time.sleep(6.5)  # unauthenticated NVD rate limit: 5 req / 30 s
    return items

def _date_windows(sdate, edate):
    """Split a date range into <=100-day chunks (NVD date-range limit)."""
    out, s = [], sdate
    while s < edate:
        e = min(s + _dt.timedelta(days=100), edate)
        out.append((s, e))
        s = e + _dt.timedelta(days=1)
    return out

def _parse_items(items):
    records = {}
    for it in items:
        rec = parse_nvd_cve(it)
        if rec:
            records[rec["id"]] = rec
    return records

def _coverage(records):
    dates = [r["published"] for r in records.values() if r.get("published")]
    return (min(dates) if dates else None, max(dates) if dates else None)

def _write_cve_cache(records, mode):
    cov = _coverage(records)
    meta = {
        "format": 2, "mode": mode,
        "fetched": _dt.datetime.now().isoformat(timespec="seconds"),
        "count": len(records),
        "coverage_from": cov[0], "coverage_to": cov[1],
    }
    save_cache(CVE_CACHE, {"meta": meta, "records": records})
    return meta

def _drop_stale_legacy(paths, keep):
    """Remove duplicate cache files left over from older versions (the
    primary cache already loaded fine, so these are redundant GBs)."""
    for p in paths:
        try:
            if p and p != keep and os.path.isfile(p):
                os.remove(p)
        except Exception:
            pass

def load_cve_cache():
    """Returns (meta, records) for the CVE cache; migrates legacy files."""
    data = load_cache(CVE_CACHE)
    if data and isinstance(data.get("records"), dict):
        _drop_stale_legacy(LEGACY_CACHES, CVE_CACHE)
        return data.get("meta") or {}, data["records"]
    for legacy in LEGACY_CACHES:
        old = load_cache(legacy)
        if old and isinstance(old.get("records"), dict):
            warn("Migrating legacy cache %s -> %s" % (legacy, CVE_CACHE))
            recs = old.get("records", {})
            meta = _write_cve_cache(recs, "legacy-migration")
            try:
                os.remove(legacy)      # free the duplicate (cache is GBs)
            except Exception:
                pass
            return meta, recs
    return None, {}

def load_kev_cache():
    """KEV cache from the cache dir; migrates legacy copies."""
    data = load_cache(KEV_CACHE)
    if data:
        _drop_stale_legacy(KEV_LEGACIES, KEV_CACHE)
        return data
    for legacy in KEV_LEGACIES:
        old = load_cache(legacy)
        if old:
            warn("Migrating legacy KEV cache %s -> %s" % (legacy, KEV_CACHE))
            save_cache(KEV_CACHE, old)
            try:
                os.remove(legacy)
            except Exception:
                pass
            return old
    return None

def cache_freshness_line(meta):
    """One-line human summary of cache age/coverage for logs and report."""
    if not meta:
        return "CVE cache: EMPTY (run --update to fetch CVE data)"
    try:
        age = (_dt.datetime.now() -
               _dt.datetime.fromisoformat(meta["fetched"])).total_seconds()
        age_d = age / 86400.0
    except Exception:
        age_d = -1
    stale = age_d > CACHE_WARN_AGE_DAYS
    line = ("CVE cache: %s CVEs, coverage %s .. %s, pulled %s (age %.1f d)%s"
            % (meta.get("count", 0), meta.get("coverage_from") or "?",
               meta.get("coverage_to") or "?",
               (meta.get("fetched") or "?")[:16], age_d,
               " - STALE, consider --update-inc" if stale else ""))
    return line

def fetch_cve_full(since_year=None):
    """Full (re)fetch: all CVEs, or those published since --since YEAR."""
    key = os.environ.get("NVD_API_KEY")
    stats = {"pages": 0, "got": 0, "total": 0}
    records = {}
    if since_year:
        sdate = _dt.date(int(since_year), 1, 1)
        edate = _dt.date.today() + _dt.timedelta(days=1)
        wins = _date_windows(sdate, edate)
        info("Fetching CVEs published %s.. from NVD (%d window(s)%s)..." %
             (sdate.isoformat(), len(wins),
              ", API key present" if key else
              " - unauthenticated rate limits apply; this can take minutes"))
        for (w0, w1) in wins:
            params = "pubStartDate=%s&pubEndDate=%s" % (_iso(w0), _iso(w1))
            items = _fetch_pages(params, key, stats,
                                 "%s..%s" % (w0.isoformat(), w1.isoformat()))
            records.update(_parse_items(items))
    else:
        info("Fetching ALL CVEs from NVD%s..." %
             (", API key present" if key else
              " - unauthenticated rate limits apply; this can take ~30 min"))
        items = _fetch_pages("", key, stats, "all CVEs")
        records.update(_parse_items(items))
    meta = _write_cve_cache(records, "full")
    ok("CVE cache written: %d CVEs (%s)" % (meta["count"], CACHE_DIR))
    return meta

def fetch_cve_incremental():
    """Differential update: only CVEs published or modified since the last
    cache pull (uses NVD pubStartDate and lastModStartDate queries)."""
    meta, records = load_cve_cache()
    if meta is None or not records:
        die("No CVE cache found - run --update first (full fetch).")
    key = os.environ.get("NVD_API_KEY")
    stats = {"pages": 0, "got": 0, "total": 0}
    try:
        last = _dt.datetime.fromisoformat(meta["fetched"])
    except Exception:
        die("Cache metadata has no valid 'fetched' timestamp; run --update.")
    sdate = (last - _dt.timedelta(days=2)).date()
    edate = _dt.date.today() + _dt.timedelta(days=1)
    wins = _date_windows(sdate, edate)
    info("Differential update: fetching CVEs published/modified since %s "
         "(%d window(s))..." % (sdate.isoformat(), len(wins) * 2))
    added, refreshed = 0, 0
    for (w0, w1) in wins:
        for params in ("pubStartDate=%s&pubEndDate=%s" % (_iso(w0), _iso(w1)),
                       "lastModStartDate=%s&lastModEndDate=%s" %
                       (_iso(w0), _iso(w1))):
            items = _fetch_pages(params, key, stats,
                                 params.split("&")[0][:60])
            for (cid, rec) in _parse_items(items).items():
                if cid not in records:
                    added += 1
                else:
                    refreshed += 1
                records[cid] = rec
    ok("Differential update: +%d new, %d refreshed" % (added, refreshed))
    _write_cve_cache(records, "incremental")

def _nvd_metric(rec):
    """Extract (score, severity, vector) preferring CVSS 3.1 > 3.0 > 4 > 2."""
    metrics = rec.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40",
                "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        data = arr[0]
        d = data.get("cvssData") or {}
        score = d.get("baseScore")
        if score is None:
            score = data.get("baseScore")
        vec = d.get("vectorString") or data.get("attackComplexibility") or ""
        try:
            score = float(score)
        except Exception:
            score = 0.0
        sev = (d.get("baseSeverity") or data.get("baseSeverity") or
               (score_to_sev(score)))
        return score, str(sev).lower(), str(vec)
    return 0.0, "none", ""

def score_to_sev(s):
    s = float(s or 0)
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "none"

def parse_affected_products(cve):
    """Parse CNA-style 'affected' blocks (common for 2026 CVEs) into the
    same product-dict shape as CPE configurations."""
    products = []
    for block in (cve.get("affected") or []):
        for ad in (block.get("affectedData") or []):
            entries = []
            for cpe in (ad.get("cpes") or []):
                p = parse_cpe(cpe)
                if p:
                    entries.append(p)
            if not entries:
                vendor = (ad.get("vendor") or "").strip().lower()
                product = (ad.get("product") or "").strip().lower()
                if product and product not in ("n/a", "*"):
                    entries.append(("a", vendor, product, "*"))
            vers = ad.get("versions") or []
            dstat = (ad.get("defaultStatus") or "").lower()
            for (ptype, vendor, product, cver) in entries:
                if vers:
                    for v in vers:
                        st = (v.get("status") or "").lower()
                        if st and st != "affected":
                            continue
                        has_range = any(v.get(k) for k in
                                        ("lessThan", "lessThanOrEqual",
                                         "greaterThan", "greaterThanOrEqual"))
                        if has_range:
                            # 'version' acts as the lower bound when no
                            # explicit greater* bound is given
                            start_inc = (v.get("greaterThanOrEqual") or
                                         v.get("version") or None)
                            products.append({
                                "ptype": ptype, "vendor": vendor,
                                "product": product,
                                "version": "*", "start_inc": start_inc,
                                "start_exc": v.get("greaterThan"),
                                "end_inc": v.get("lessThanOrEqual"),
                                "end_exc": v.get("lessThan"),
                                "vulnerable": True,
                            })
                        else:
                            products.append({
                                "ptype": ptype, "vendor": vendor,
                                "product": product,
                                "version": v.get("version") or cver or "*",
                                "start_inc": None, "start_exc": None,
                                "end_inc": None, "end_exc": None,
                                "vulnerable": True,
                            })
                else:
                    if dstat and dstat != "affected":
                        continue
                    products.append({
                        "ptype": ptype, "vendor": vendor, "product": product,
                        "version": cver or "*", "start_inc": None,
                        "start_exc": None, "end_inc": None, "end_exc": None,
                        "vulnerable": True,
                    })
    return products

def parse_nvd_cve(it):
    """Normalize one NVD API-2.0 vulnerability entry."""
    cve = it.get("cve") or it
    cid = cve.get("id") or cve.get("cveId") or ""
    if not cid or not cid.startswith("CVE"):
        return None
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "eng":
            desc = d.get("value") or ""
            break
        desc = desc or (d.get("value") or "")
    score, sev, vec = _nvd_metric(cve)
    refs = []
    for r in (cve.get("references") or [])[:8]:
        u = r.get("url") or ""
        if u:
            refs.append(u)
    products = []
    for cfg in (cve.get("configurations") or []):
        for node in (cfg.get("nodes") or []):
            for m in (node.get("cpeMatch") or []):
                crit = (m.get("criteria") or m.get("cpeCriteria") or
                        m.get("cpe23Uri") or "")
                p = parse_cpe(crit)
                if not p:
                    continue
                ptype, vendor, product, cver = p
                products.append({
                    "ptype": ptype, "vendor": vendor, "product": product,
                    "version": cver,
                    "start_inc": m.get("versionStartIncluding"),
                    "start_exc": m.get("versionStartExcluding"),
                    "end_inc": m.get("versionEndIncluding"),
                    "end_exc": m.get("versionEndExcluding"),
                    "vulnerable": bool(m.get("vulnerable", True)),
                })
    products.extend(parse_affected_products(cve))
    seen = set()
    uniq_products = []
    for p in products:
        k = (p["ptype"], p["vendor"], p["product"], p["version"],
             p.get("end_exc"), p.get("end_inc"), p.get("start_exc"),
             p.get("start_inc"))
        if k in seen:
            continue
        seen.add(k)
        uniq_products.append(p)
    products = uniq_products
    published = (cve.get("published") or "")[:10]
    return {"id": cid, "desc": desc, "score": score, "severity": sev,
            "vector": vec, "published": published, "refs": refs,
            "products": products, "kev": False, "kev_due": None,
            "kev_action": None, "kev_added": None, "ransomware": None}

def parse_cpe(criteria):
    """Parse a CPE 2.3 / CPE 1.x criteria string -> (type, vendor, product,
    version) or None. The CPE `update` field (e.g. linux_kernel 7.0:rc1) is
    folded into the version so `7.0:rc1` is compared as '7.0rc1' and cannot
    prefix-match a released '7.0.0' kernel — this was the CVE-2026-31431
    false-positive mechanism."""
    if not criteria or not criteria.startswith("cpe"):
        return None
    parts = criteria.split(":")
    try:
        i = 1
        if parts[i] == "2.3":
            i += 1
        ptype = parts[i]            # a | o | e | h | ...
        vendor = parts[i + 1]
        product = parts[i + 2]
        cver = parts[i + 3]
        upd = parts[i + 4]
    except IndexError:
        return None
    if not product or product in ("*", ""):
        return None
    cver = cver.strip("\\")
    upd = (upd or "").strip("\\")
    if upd and upd not in ("*", "-") and cver not in ("*", "-"):
        cver = cver + upd
    return (ptype, vendor.strip("\\").lower(), product.strip("\\").lower(),
            cver)

def fetch_kev(force=False):
    """CISA Known Exploited Vulnerabilities catalog -> cve_id -> entry."""
    cached = load_cache(KEV_CACHE)
    if cached is not None and not force and cache_age(KEV_CACHE) < 24 * 3600:
        return cached
    try:
        raw = http_get(KEV_URL, timeout=45)
        js = json.loads(raw.decode("utf-8", "replace"))
        if isinstance(js.get("vulnerabilities"), list):
            save_cache(KEV_CACHE, js)
            info("KEV catalog refreshed (%d entries)" %
                 len(js["vulnerabilities"]))
            return js
    except Exception as e:
        warn("KEV fetch failed (%s)%s" % (e, " - using cache" if cached
             else " - no KEV data"))
    if cached is not None:
        info("Using cached KEV catalog (%d entries, age %.1f h)" %
             (len(cached.get("vulnerabilities", [])),
              cache_age(KEV_CACHE) / 3600.0))
    return cached

# ------------------------------------------------- bundled EOL seed rules ---
# Offline bootstrap: lifecycle/EOL checks (no invented CVE IDs). These run
# whether online or not and land in their own report section.
SEED_EOL = [
    {"product": "php", "below": "8.3", "label": "PHP < 8.3",
     "note": "PHP 8.2 reached EOL late 2026 (security support ended); "
             "8.1 and older are already unsupported. Upgrade to a supported "
             "8.x/9.x release."},
    {"product": "python", "below": "3.10", "label": "CPython < 3.10",
     "note": "CPython 3.9 EOL'd Oct 2025; 3.8 and older are unsupported."},
    {"product": "nodejs", "below": "20", "label": "Node.js < 20",
     "note": "Node 18 reached EOL Apr 2025; Node 16 and older are unsupported."},
    {"product": "openssl", "below": "3.0", "label": "OpenSSL < 3.0",
     "note": "OpenSSL 1.1.1 and 1.0.2 are EOL; migrate to 3.x."},
    {"product": "postgresql", "below": "14", "label": "PostgreSQL < 14",
     "note": "PostgreSQL 13 reached EOL Nov 2025; older majors unsupported."},
    {"product": "linux_kernel", "below": "6.1", "label": "Kernel < 6.1 LTS",
     "note": "Older kernel LTS branches (5.15 and earlier) are past or near "
             "EOL; distro backports may apply - verify vendor advisory."},
    {"product": "mysql", "below": "8.0", "label": "MySQL < 8.0",
     "note": "MySQL 5.7 is EOL; upgrade to 8.x or MariaDB equivalent."},
    {"product": "openjdk", "below": "17", "label": "OpenJDK < 17",
     "note": "JDK 8/11 are long-cycle but pre-17 releases lack current "
             "hardening; move to a supported LTS."},
    {"product": "tomcat", "below": "9.0", "label": "Tomcat < 9",
     "note": "Tomcat 8.x and older are EOL; use 9.x+ (ideally 10.x)."},
    {"product": "elasticsearch", "below": "8", "label": "Elasticsearch < 8",
     "note": "7.x lines are aging; check EOL policy and upgrade."},
]
# ============================================================ inventory =====
# Inventory items: dicts {name, version, src, evidence}
#   src in: dpkg | rpm | pacman | apk | pip | cmdline | uname | osrelease

def _pkgs_dpkg():
    rc, out, _ = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
    items = []
    if rc == 0:
        for line in out.splitlines():
            bits = line.split("\t")
            if len(bits) == 2 and bits[0].strip():
                name, ver = bits[0].strip(), bits[1].strip()
                if SNAP_SHIM_RE.match(ver):
                    # Transitional shim whose payload is a snap: the string is
                    # packaging metadata, not a version. The real version comes
                    # from `snap list`; without it no range claim is possible.
                    items.append((name, "", "snap-shim"))
                    continue
                items.append((name, ver, "dpkg"))
    return items

SNAP_SHIM_RE = re.compile(r"^\d+:1snap\d*-")

def parse_snap_list(out):
    """Parse `snap list` output into (name, version, 'snap') items."""
    items = []
    for line in (out or "").splitlines()[1:]:
        bits = line.split()
        if len(bits) >= 2 and bits[1]:
            items.append((bits[0], bits[1], "snap"))
    return items

def _pkgs_snap():
    """Snap versions, read-only (`snap list`). A snap ships the upstream build,
    so its version is what an upstream advisory range applies to."""
    if not have_cmd("snap"):
        return []
    rc, out, _ = run_cmd(["snap", "list"])
    return parse_snap_list(out) if rc == 0 else []

def _pkgs_rpm():
    rc, out, _ = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"])
    items = []
    if rc == 0:
        for line in out.splitlines():
            bits = line.split("\t")
            if len(bits) == 2 and bits[0].strip():
                items.append((bits[0].strip(), bits[1].strip(), "rpm"))
    return items

def _pkgs_pacman():
    rc, out, _ = run_cmd(["pacman", "-Q"])
    items = []
    if rc == 0:
        for line in out.splitlines():
            bits = line.strip().split()
            if len(bits) >= 2:
                items.append((bits[0], bits[1], "pacman"))
    return items

def _pkgs_apk():
    rc, out, _ = run_cmd(["apk", "info", "-v"])
    items = []
    if rc == 0:
        for line in out.splitlines():
            m = re.match(r"^(.+)-([0-9][^-]*)$", line.strip())
            if m:
                items.append((m.group(1), m.group(2), "apk"))
    return items

def _pkgs_pip():
    items = []
    rc, out, _ = run_cmd([sys.executable or "python3", "-m", "pip", "list",
                          "--format=json"], timeout=40)
    if rc != 0:
        rc, out, _ = run_cmd(["pip3", "list", "--format=json"], timeout=40)
    if rc == 0 and out.strip().startswith("["):
        try:
            for p in json.loads(out):
                # pip package names that collide with a DIFFERENT product's
                # CPE records (python docker SDK != docker engine)
                name = PIP_NAME_REWRITE.get((p.get("name") or "").lower(),
                                            p.get("name") or "")
                items.append((name, p.get("version", ""), "pip"))
        except Exception:
            pass
    return items

PIP_NAME_REWRITE = {"docker": "docker-py"}

PKG_COLLECTORS = [_pkgs_dpkg, _pkgs_rpm, _pkgs_pacman, _pkgs_apk, _pkgs_pip,
                  _pkgs_snap]

VERSION_CMDS = [
    # (argv, product, version-extract-regex)
    (["nginx", "-v"], "nginx", r"nginx[/\s]*([\d.]+)"),
    (["httpd", "-v"], "apache_httpd", r"Apache[/\s]*([\d.]+)"),
    (["apache2", "-v"], "apache_httpd", r"Apache[/\s]*([\d.]+)"),
    (["ssh", "-V"], "openssh", r"OpenSSH[_\s]+([\d.p]+)"),
    (["psql", "--version"], "postgresql", r"([\d.]+)"),
    (["mysql", "--version"], "mysql", r"Distro\.\d+|([\d.]+)"),
    (["mariadb", "--version"], "mariadb", r"([\d.]+)"),
    (["redis-server", "--version"], "redis", r"v=([\d.]+)"),
    (["node", "-v"], "nodejs", r"v([\d.]+)"),
    (["php", "--version"], "php", r"^PHP ([\d.]+)"),
    (["docker", "-v"], "docker", r"version ([\d.]+)"),
    (["containerd", "--version"], "containerd", r"version ([\d.]+)"),
    (["smbclient", "--version"], "samba", r"version ([\d.]+)"),
    (["openssl", "version"], "openssl", r"OpenSSL ([\d.]+)"),
    (["curl", "--version"], "curl", r"^curl ([\d.]+)"),
    (["python3", "-V"], "python", r"([\d.]+)"),
    (["java", "-version"], "openjdk", r'version "([\d._]+)"'),
    (["git", "--version"], "git", r"git version ([\d.]+)"),
]

def inventory_from_output(os_out, kernel_out, pkg_lines, cmdline_out,
                         src_name="remote"):
    """Parse combined inventory output from a (remote) shell session."""
    items = []
    m = re.search(r"^NAME=([^=\n]*)$", os_out, re.M)
    v = re.search(r"^VERSION_ID=([^=\n]*)$", os_out, re.M)
    if m:
        distro = (m.group(1) or "").strip().strip('"')
        dv = (v.group(1) if v else "").strip().strip('"')
        items.append({"name": distro, "version": dv, "src": "osrelease",
                      "evidence": "/etc/os-release: %s %s" % (distro, dv)})
    di = re.search(r"^ID=([^=\n]*)$", os_out, re.M)
    if di:
        items.append({"name": di.group(1).strip().strip('"'),
                      "version": dv, "src": "osrelease-id",
                      "evidence": "distro ID: " + di.group(1).strip()})
    dc = re.search(r"^VERSION_CODENAME=([^=\n]*)$", os_out, re.M)
    if dc:
        items.append({"name": dc.group(1).strip().strip('"'), "version": dv,
                      "src": "os-codename",
                      "evidence": "distro codename: " +
                      dc.group(1).strip()})
    m = re.search(r"Linux version (\S+)\s", kernel_out or os_out)
    if not m:
        m = re.search(r"^(\S*linux\S*)$", kernel_out, re.M)
    if m:
        items.append({"name": "linux_kernel", "version": m.group(1),
                      "src": "uname",
                      "evidence": "kernel: " + m.group(1)})
    for line in pkg_lines.splitlines():
        bits = line.split("\t")
        if len(bits) == 2 and bits[0].strip() and bits[1].strip():
            items.append({"name": bits[0].strip(), "version": bits[1].strip(),
                          "src": src_name + "-pkg",
                          "evidence": "package: %s %s" % (bits[0].strip(),
                                                          bits[1].strip())})
    for line in (cmdline_out or "").splitlines():
        m = re.match(r"^\[([\w\-]+)\]\s+(.*)$", line)
        if m and m.group(2):
            items.append({"name": m.group(1), "version": m.group(2).strip(),
                          "src": src_name + "-cmdline",
                          "evidence": "command: " + line.strip()})
    return items

def scan_local_inventory(quick=False):
    items = []
    try:
        items.append({
            "name": "scan_target_meta", "version": platform.system() or "",
            "src": "meta", "evidence": "scan target: %s (%s)" %
            (platform.node(), platform.machine())})
    except Exception:
        pass
    try:
        with open("/etc/os-release", "r") as fh:
            os_out = fh.read()
        distro = ""
        dv = ""
        for line in os_out.splitlines():
            if line.startswith("NAME="):
                distro = line.split("=", 1)[1].strip().strip('"')
            if line.startswith("VERSION_ID="):
                dv = line.split("=", 1)[1].strip().strip('"')
            if line.startswith("VERSION_CODENAME="):
                items.append({"name": line.split("=", 1)[1].strip().strip('"'),
                              "version": dv, "src": "os-codename",
                              "evidence": "distro codename: " +
                              line.split("=", 1)[1].strip().strip('"')})
        if distro:
            items.append({"name": distro, "version": dv, "src": "osrelease",
                          "evidence": "/etc/os-release: %s %s" %
                          (distro, dv)})
        dm = re.search(r'\bID=(\w[\w-]*)\b', os_out)
        if dm:
            items.append({"name": dm.group(1), "version": dv,
                          "src": "osrelease-id",
                          "evidence": "distro ID: " + dm.group(1)})
    except Exception:
        os_out = ""
    rc, uname_r, _ = run_cmd(["uname", "-r"])
    if rc == 0 and uname_r.strip():
        items.append({"name": "linux_kernel", "version": uname_r.strip(),
                      "src": "uname", "evidence": "kernel: " + uname_r.strip()})
        # Precise distro kernel package version (e.g. 7.0.0-44.44) - needed
        # for authoritative USN-based resolution
        rc2, kv, _ = run_cmd(["dpkg-query", "-W", "-f=${Version}\n",
                              "linux-image-" + uname_r.strip()])
        if rc2 == 0 and kv.strip():
            items.append({"name": "linux_kernel", "version": kv.strip(),
                          "src": "dpkg",
                          "evidence": "package linux-image-%s: %s" %
                          (uname_r.strip(), kv.strip())})
    rc, uname_a, _ = run_cmd(["uname", "-a"])
    if rc == 0:
        items.append({"name": "kernel_full", "version": uname_a.strip(),
                      "src": "uname", "evidence": uname_a.strip()})
    for coll in PKG_COLLECTORS:
        if coll is _pkgs_pip and quick:
            continue
        t0 = time.time()
        for (n, v, s) in coll():
            items.append({"name": n, "version": v, "src": s,
                          "evidence": "package: %s %s (via %s)" % (n, v, s)})
        vlog("package collector %-10s: %d items (%.1fs)" % (coll.__name__,
             len(items), time.time() - t0))
    for (argv, prod, rx) in VERSION_CMDS:
        if argv[0] == "curl" and quick:
            continue
        rc, out, errout = run_cmd(argv, timeout=15)
        blob = out + "\n" + errout
        m = re.search(rx, blob, re.M | re.I)
        if rc == 0 or (errout and m):
            if m:
                items.append({"name": prod, "version": m.group(1),
                              "src": "cmdline",
                              "evidence": "command: %s -> %s" %
                              (" ".join(argv), m.group(1))})
    return items

# ------------------------------------------------------ SSH remote scan -----
def ssh_run(user, host, port, password, key, command, timeout=30):
    """Run one command over SSH. Returns (rc, out, err)."""
    if not have_cmd("ssh"):
        return 127, "", "ssh client not found"
    base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new"]
    if port and int(port) != 22:
        base += ["-p", str(port)]
    if key:
        base += ["-i", key]
    argv = base + ["%s@%s" % (user, host), command]
    if password:
        if not have_cmd("sshpass"):
            return 127, "", ("password auth requires sshpass "
                             "(apt install sshpass) or use --ssh-key")
        env = dict(os.environ)
        env["SSHPASS"] = password
        argv = ["sshpass", "-e"] + argv
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=timeout,
                               text=True, env=env)
            return p.returncode, p.stdout or "", p.stderr or ""
        except Exception as e:
            return 126, "", str(e)
    return run_cmd(argv, timeout=timeout)

def ssh_scan(user, host, port, password, key, quick=False):
    """Authenticated remote inventory over SSH (read-only commands)."""
    warn("SSH password auth uses sshpass; prefer key auth when possible.")
    prelude = ("{ command -v dpkg-query >/dev/null && dpkg-query -W -f='${Package}\\t${Version}\\n'; } 2>/dev/null; "
               "{ command -v rpm >/dev/null && rpm -qa --qf '%{NAME}\\t%{VERSION}\\n'; } 2>/dev/null; "
               "{ command -v pacman >/dev/null && pacman -Q; } 2>/dev/null; "
               "{ command -v apk >/dev/null && apk info -v; } 2>/dev/null; "
               "{ v=$(dpkg-query -W -f='${Version}\\n' \"linux-image-$(uname -r)\" 2>/dev/null); [ -n \"$v\" ] && printf 'linux_kernel\\t%s\\n' \"$v\"; } 2>/dev/null; "
               "echo '---OS---'; cat /etc/os-release 2>/dev/null; echo '---KRNL---'; uname -r; echo '---CMDS---'; "
               "for c in 'nginx -v:nginx' 'apache2 -v:apache_httpd' 'httpd -v:apache_httpd' 'ssh -V:openssh' 'psql --version:postgresql' 'mysql --version:mysql' 'redis-server --version:redis' 'node -v:nodejs' 'php --version:php' 'docker -v:docker' 'openssl version:openssl'; do "
               "p=${c%%:*}; q=${c##*:}; r=$($p 2>&1); [ -n \"$r\" ] && printf '[%s] %s\\n' \"$q\" \"$r\" | head -c 200; done; echo '---END---'")
    rc, out, serr = ssh_run(user, host, port, password, key, prelude, timeout=90)
    if rc != 0 and "Permission denied" in (serr or ""):
        err("SSH auth failed: %s" % serr.strip()[:200])
        return None
    if rc != 0 and not out:
        return None

    def after(marker):
        try:
            return (out or "").split(marker, 1)[1]
        except IndexError:
            return ""
    blob_os = after("---OS---").split("---KRNL---")[0]
    blob_krnl = after("---KRNL---").split("---CMDS---")[0]
    blob_cmd = after("---CMDS---").split("---END---")[0]
    pkg_out = (out or "").split("---OS---")[0]
    items = inventory_from_output(blob_os, blob_krnl, pkg_out, blob_cmd,
                                  src_name="ssh")
    ok("SSH remote inventory: %d items from %s" % (len(items), host))
    return items
# ===================================================== network probes =======
# All probes are strictly read-only: TCP connect + banner read, HTTP GET/HEAD
# of harmless endpoints, or protocol handshakes that change no state.

def _recv(sock, want=1024, timeout=None):
    if timeout:
        sock.settimeout(timeout)
    try:
        return sock.recv(want)
    except Exception:
        return b""

def _recv_line(sock, timeout=3.0):
    buf = b""
    sock.settimeout(timeout)
    try:
        while b"\n" not in buf and len(buf) < 4096:
            ch = sock.recv(1)
            if not ch:
                break
            buf += ch
    except Exception:
        pass
    return buf

def tcp_connect(host, port, timeout):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        return s
    except Exception:
        return None

def parse_banner_products(text):
    """Extract (product, version) pairs from a service banner string."""
    out = []
    known = [
        (r"Exim[-_ ]*v?([\d.]+)", "exim"),
        (r"[Vv]sftp(?:d)?[\s(]*([\d.]+)", "vsftpd"),
        (r"Pure-?FTPd\s*\(?([\d.]+)?", "pure_ftpd"),
        (r"Dovecot(?:\s+(?:version\s+)?v?([\d.]+))?", "dovecot"),
        (r"Postfix", "postfix"),
        (r"Sendmail\s*([\d.]+)?", "sendmail"),
        (r"ProFTPD\s*([\d.]+)?", "proftpd"),
        (r"Samba\s+(?:smbd\s+)?v?([\d.]+)", "samba"),
        (r"nginx[/\s]*([\d.]+)", "nginx"),
        (r"Apache(?:/|\s*v)?([\d.]+)", "apache_httpd"),
        (r"Microsoft FTP Service|IIS\s*[\d.]*", "microsoft_ftp"),
        (r"OpenSSH[_\s]+(?:Portable)?[\s_]*([\d.p]+)", "openssh"),
        (r"FileZilla\s*([\d.]+)?", "filezilla"),
    ]
    for rx, prod in known:
        m = re.search(rx, text, re.I)
        if m:
            ver = m.group(1) if m.groups() and m.group(1) else ""
            out.append((prod, ver, text.strip()[:200]))
    m = re.search(r"\b([\w\-]{3,})[/ ]v?([\d][\w.\-]*[\w\-.])", text)
    if m and norm_product(m.group(1)) not in ("", "version"):
        out.append((norm_product(m.group(1)), m.group(2), text.strip()[:200]))
    return out

def probe_ssh_banner(sock):
    data = _recv(sock, 512, timeout=4)
    if not data or b"SSH" not in data:
        return None
    text = data.decode("utf-8", "replace").splitlines()[0]
    m2 = re.search(r"OpenSSH[_\s]+([\d.p]+)", text)
    if m2:
        prod, ver = "openssh", m2.group(1)
    else:
        prods = parse_banner_products(text)
        prod, ver = (prods[0][0], prods[0][1]) if prods else ("", "")
    ev = "banner: " + text
    return {"service": "ssh",
            "products": ([(prod, ver, ev)] if prod else []),
            "note": ev if not prod else ""}

def probe_http(sock, host, port, tls, timeout, notes):
    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        return None
    req = ("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
           "Accept: */*\r\nConnection: close\r\n\r\n" % (host, UA))
    products = []
    try:
        sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = _recv(sock, 4096, timeout=timeout)
            if not chunk:
                break
            buf += chunk
    except Exception:
        return None
    head = buf.decode("utf-8", "replace").split("\r\n\r\n")[0]
    if not head.startswith("HTTP"):
        return None
    lower = head.lower()
    headers = {}
    for line in head.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    server = headers.get("server", "")
    if server:
        for (p, v, ev) in parse_banner_products(server):
            products.append((p, v, "HTTP Server header: " + ev))
    xpb = headers.get("x-powered-by", "")
    if xpb:
        for (p, v, ev) in parse_banner_products(xpb):
            products.append((p, v, "X-Powered-By: " + ev))
    m = re.search(r"^HTTP/\d\.\d\s+(\d\d\d)", head, re.M)
    code = m.group(1) if m else ""
    return {"service": "http%s" % ("s" if tls else ""),
            "products": products,
            "http_code": code,
            "server_header": server,
            "powered_by": xpb}

def probe_mysql(sock, timeout):
    def recvn(n):
        buf = b""
        while len(buf) < n:
            c = _recv(sock, n - len(buf), timeout=timeout)
            if not c:
                return None
            buf += c
        return buf
    hdr = recvn(4)
    if not hdr or len(hdr) < 4:
        return None
    ln = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    if ln < 2 or ln > 256:
        return None
    payload = recvn(ln)
    if not payload or len(payload) < 2:
        return None
    ver = payload[1:].split(b"\x00")[0]
    text = ver.decode("utf-8", "replace")
    prod = "mariadb" if "MariaDB" in text else "mysql"
    return {"service": "mysql", "products": [(prod, text, "MySQL handshake: "
                                             + text)]}

def probe_redis(sock, timeout):
    try:
        sock.sendall(b"PING\r\n")
    except Exception:
        return None
    first = _recv_line(sock, timeout=timeout)
    if not first:
        return None
    line = first.strip()
    if line.startswith(b"+PONG") or line.startswith(b"-") or \
       line.startswith(b"+"):
        try:
            sock.sendall(b"INFO server\r\n")
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                c = _recv(sock, 4096, timeout=timeout)
                if not c:
                    break
                buf += c
            blob = buf.decode("utf-8", "replace")
            m = re.search(r"redis_version:([\d.]+)", blob)
            if m:
                return {"service": "redis",
                        "products": [("redis", m.group(1),
                                      "Redis INFO server response")]}
            if "protected mode" in blob.lower() or "noauth" in blob.lower():
                return {"service": "redis",
                        "products": [],
                        "note": "Redis requires auth / protected mode; "
                                "version not collected (good hardening)"}
        except Exception:
            pass
        return {"service": "redis", "products": [], "note":
                "Redis present (PING answered); version unknown"}
    return None

def probe_generic_banner(sock, timeout):
    data = _recv(sock, 1024, timeout=timeout)
    if not data:
        return None
    text = data.decode("utf-8", "replace")
    prods = parse_banner_products(text)
    svc = "generic"
    low = text.lower()
    for kw, name in (("ftp", "ftp"), ("smtp", "smtp"), ("pop3", "pop3"),
                     ("imap", "imap"), ("rfb", "vnc")):
        if kw in low:
            svc = name
            break
    if text.startswith("RFB "):
        svc = "vnc"
    return {"service": svc, "products": [(p, v, "banner: " + ev)
                                         for (p, v, ev) in prods]}

def probe_port(host, port, timeout, notes):
    sock = tcp_connect(host, port, timeout)
    if not sock:
        return None
    try:
        kind = PORT_HANDLERS.get(port, "banner")
        res = None
        if kind == "ssh":
            res = probe_ssh_banner(sock)
        elif kind == "http":
            res = probe_http(sock, host, port, False, timeout, notes)
        elif kind == "https":
            res = probe_http(sock, host, port, True, timeout, notes)
        elif kind == "mysql":
            res = probe_mysql(sock, timeout) or probe_generic_banner(
                sock, timeout)
        elif kind == "redis":
            res = probe_redis(sock, timeout) or probe_generic_banner(
                sock, timeout)
        elif kind == "none":
            res = probe_generic_banner(sock, timeout)
            if res is None:
                res = {"service": "unknown", "products": []}
        else:
            res = probe_generic_banner(sock, timeout)
        if res and not res.get("products"):
            res.setdefault("products", [])
        if res is None:
            # silent service on non-HTTP port
            res = {"service": "unknown", "products": []}
        res["port"] = port
        return res
    finally:
        try:
            sock.close()
        except Exception:
            pass

def network_scan(host, ports, timeout, quick=False):
    """Scan ports and fingerprint services. Returns list of results."""
    plist = list(ports)
    if quick:
        plist = [p for p in plist if p in (22, 80, 443, 445, 3306, 3389,
                                           5432, 6379, 8080, 8443)]
    info("Probing %d TCP port(s) on %s (read-only)..." % (len(plist), host))
    results = []
    notes = []
    t0 = time.time()
    with _cf.ThreadPoolExecutor(max_workers=min(32, len(plist) or 1)) as ex:
        futs = {ex.submit(probe_port, host, p, timeout, notes): p
                for p in plist}
        for f in _cf.as_completed(futs):
            r = f.result()
            if r:
                results.append(r)
    results.sort(key=lambda r: r.get("port", 0))
    vlog("network probe pass done in %.1fs, %d responsive port(s)" %
         (time.time() - t0, len(results)))
    return results
# ============================================ distro (USN) verification ====
# Authoritative accuracy layer for distro-managed software: Ubuntu Security
# Notices say exactly which source-package version fixes which CVE on which
# release. Version guessing against upstream CPE ranges cannot do that
# (distro kernels/ABI builds carry backported fixes), so:
#   - a USN fix <= installed version  -> the finding is DROPPED (patched)
#   - a USN fix >  installed version  -> CONFIRMED, fix = that version
#   - no USN covering CVE+package     -> POTENTIAL (verify the tracker)
USN_API = "https://ubuntu.com/security/notices.json"
DPKG_FAMILY_SRCS = {"dpkg", "ssh-pkg", "rpm", "pacman", "apk", "uname"}
DISTRO_PKG_ALIASES = {
    "libssl3": "openssl", "libssl3t64": "openssl",
    "libcurl4": "curl", "libcurl4t64": "curl", "curl": "curl",
    "docker": "docker.io", "docker_io": "docker.io",
    "containerd": "containerd", "nodejs": "nodejs", "git": "git",
    "ffmpeg": "ffmpeg", "firefox": "firefox", "samba": "samba",
    "nginx": "nginx", "apache_httpd": "apache2", "bind": "bind9",
    "glibc": "glibc", "zlib": "zlib", "libexpat1": "expat",
    "expat": "expat", "libxml2": "libxml2", "sqlite": "sqlite3",
    "sqlite3": "sqlite3", "redis": "redis", "postgresql": "postgresql",
    "mysql": "mysql", "mariadb": "mariadb", "samba4": "samba",
    # dpkg binary names -> source package (for cmdline→dpkg resolution);
    # keys are NORMALIZED names (norm_product form: underscores)
    "openssh_client": "openssh", "openssh_server": "openssh",
    "openssh_sftp_server": "openssh", "openssh": "openssh",
    "ssh": "openssh",
}

def load_distro_cache():
    d = load_cache(DISTRO_CACHE)
    if d and isinstance(d.get("fixed"), dict) and \
            int(d.get("format") or 0) >= 2:
        return d
    return None

def distro_cache_line(data):
    if not data:
        return "Distro status cache: EMPTY (run --update-inc for distro-" \
               "accurate verification)"
    try:
        age = (_dt.datetime.now() -
               _dt.datetime.fromisoformat(data["fetched"])).total_seconds()
    except Exception:
        age = 0
    return ("Distro status cache: release %s, %d CVEs with Ubuntu fixes, "
            "pulled %s (age %.1f d)" % (data.get("release") or "?",
            data.get("count") or 0, (data.get("fetched") or "?")[:16],
            age / 86400.0))

def parse_usn_notice(notice, codename):
    """Extract cve -> {source-package: set(fixed versions)} from one notice.
    ONLY is_source entries count: binary entries (linux-image-*, libssl3*,
    ...) belong to flavor/variant sources and merging them caused the
    cloud-flavor kernel versions to masquerade as generic fixes."""
    fixed = {}
    rp = (notice.get("release_packages") or {}).get(codename) or []
    srcs = [p for p in rp if p.get("is_source") and p.get("name") and
            p.get("version")]
    if not srcs:
        return fixed
    for cv in (notice.get("cves") or []):
        cid = cv.get("id") if isinstance(cv, dict) else cv
        if not cid:
            continue
        for p in srcs:
            fixed.setdefault(cid, {}).setdefault(
                p["name"].lower(), set()).add(p["version"])
    return fixed

def fetch_usn_data(codename):
    """Fetch every Ubuntu Security Notice for one release codename and build
    cve -> source-package -> [fixed versions]."""
    if not codename:
        warn("No distro codename known (not Ubuntu/Debian?) - skipping USN "
             "fetch; distro-accurate verification disabled.")
        return None
    info("Fetching Ubuntu security notices for release '%s' (paginated, "
         "~1 min)..." % codename)
    fixed = {}
    offset, pages, total = 0, 0, None
    while True:
        url = ("%s?limit=20&release=%s&offset=%d"
               % (USN_API, codename, offset))
        try:
            raw = http_get(url, timeout=45)
        except Exception as e:
            warn("USN fetch failed: %s" % e)
            break
        try:
            js = json.loads(raw.decode("utf-8", "replace"))
        except Exception as e:
            warn("USN JSON parse failed: %s" % e)
            break
        total = js.get("total_results", total)
        notices = js.get("notices", []) or []
        pages += 1
        for n in notices:
            for cid, pkgs in parse_usn_notice(n, codename).items():
                for pkg, vs in pkgs.items():
                    fixed.setdefault(cid, {}).setdefault(
                        pkg, set()).update(vs)
        offset += len(notices)
        if not notices or (total and offset >= total):
            break
        time.sleep(0.2)
    fixed2 = {cid: {p: sorted(vs) for p, vs in pkgs.items()}
              for cid, pkgs in fixed.items()}
    meta = {"format": 2, "release": codename, "count": len(fixed2),
            "pages": pages,
            "fetched": _dt.datetime.now().isoformat(timespec="seconds"),
            "fixed": fixed2}
    save_cache(DISTRO_CACHE, meta)
    ok("USN data cached: %d CVEs with Ubuntu fixes on %s (%d pages)" %
       (len(fixed2), codename, pages))
    return meta

def local_codename():
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                if line.startswith("VERSION_CODENAME="):
                    return line.split("=", 1)[1].strip().strip('"').lower()
    except Exception:
        pass
    return None

def _host_codename(inv):
    """Release the host itself reports in its own inventory (None if unknown)."""
    for item in inv or []:
        if item.get("src") == "os-codename" and item.get("name"):
            return str(item["name"]).strip().lower()
    return None

def authority_release(inv, cache_release):
    """-> (release this host must be judged against, mismatch_bool).

    The distro cache holds fix rows for ONE release. A fix version published
    for that release says nothing about a host running a different release, so
    a host that reports its own codename is judged against its own codename,
    and the cached rows are not authority for it. Every verdict is then read
    from - and named by - the release it came from.
    """
    host_c = _host_codename(inv)
    if host_c and cache_release and host_c != cache_release:
        return host_c, True
    return host_c or cache_release, False

def kernel_flavor_source(uname_r):
    """Map a kernel release string to its Ubuntu source-package name:
    7.0.0-44-generic -> 'linux' (generic); 6.8.0-1012-aws -> 'linux-aws'."""
    s = str(uname_r or "").strip().lower()
    m = re.match(r"^\d+\.\d+\.\d+[-+]\d+(?:\.\d+)*[-+](?P<fl>.+)$", s)
    fl = m.group("fl") if m else "generic"
    fl = re.sub(r"-(?:hwe|edge|fips)$", "", fl)
    table = {"generic": "linux", "lowlatency": "linux-lowlatency",
             "realtime": "linux-realtime", "raspi": "linux-raspi",
             "aws": "linux-aws", "azure": "linux-azure",
             "gcp": "linux-gcp", "gke": "linux-gke",
             "oracle": "linux-oracle", "ibm": "linux-ibm",
             "kvm": "linux-kvm", "oem": "linux-oem",
             "snapdragon": "linux-snapdragon",
             "riscv": "linux-riscv", "starfive": "linux-starfive",
             "xilinx": "linux-xilinx", "bluefield": "linux-bluefield",
             "fips": "linux-fips", "iot": "linux-iot",
             "intel": "linux-intel", "nvidia": "linux-nvidia",
             "intel-iotg": "linux-intel-iotg",
             "gkeop": "linux-gkeop", "raspi-realtime": "linux-raspi",
             }
    if fl in table:
        return table[fl]
    for suf in ("-64k", "-lowlatency", "-drip", "-uc"):
        if fl.endswith(suf) and fl[:-len(suf)] in table:
            return table[fl[:-len(suf)]]
    return "linux-%s" % fl if fl != "generic" else "linux"

def distro_pkg_candidates(product_key, uname_r=None):
    if product_key in KERNEL_PRODUCTS:
        return [kernel_flavor_source(uname_r)]
    c = DISTRO_PKG_ALIASES.get(product_key)
    return [c] if c else [product_key]

def kernel_base_version(ver):
    """7.0.0-44-generic -> 7.0.0 (upstream base; ABI suffix is meaningless
    against upstream version ranges)."""
    m = re.match(r"^([0-9]+\.[0-9]+\.[0-9]+)", str(ver or ""))
    return m.group(1) if m else (ver or "")

def _uname_to_pkgver(ver):
    """7.0.0-44-generic -> 7.0.0-44.44 (Ubuntu kernel package version)."""
    return re.sub(r"-(\d+)-generic", r"-\1.\1", str(ver or ""))

def kernel_pkg_version(inventory):
    best = None
    for item in inventory:
        if norm_product(item.get("name")) in KERNEL_PRODUCTS and \
                item.get("src") in ("dpkg", "ssh-pkg") and item.get("version"):
            v = item["version"]
            if best is None or dpkg_cmp(v, best) > 0:
                best = v
    return best

def _dpkg_version_for(inventory, product_key):
    """Version of the distro package backing product_key, if installed."""
    cands = set(distro_pkg_candidates(product_key))
    for item in inventory:
        if item.get("src") in ("dpkg", "ssh-pkg") and item.get("version"):
            n = norm_product(item.get("name") or "")
            if n == product_key or n in cands or \
                    n in DISTRO_PKG_ALIASES and \
                    DISTRO_PKG_ALIASES[n] in cands:
                return item["version"]
    return None

def _is_esm_version(v):
    return bool(re.search(r"[~+.]esm", str(v or ""), re.I))

def _is_os_finding(f):
    """OS-level CPE finding (canonical:ubuntu_linux etc.): the platform
    claim, refutable via the OS kernel's authoritative fix state."""
    return f["product"] in OS_CPE_PRODUCTS or \
        set(f.get("srcs") or []) <= {"osrelease", "osrelease-id"}

def resolve_distro_status(findings, inv_map):
    """Apply authoritative USN resolution to distro-managed findings.
    A host reporting a release other than the cached one is not judged by the
    cached rows: it keeps POTENTIAL and names the difference (see
    authority_release). Returns (findings, applied_bool)."""
    data = load_distro_cache()
    if not data:
        return findings, False
    codename = (data.get("release") or "").lower()
    fixed = data["fixed"]
    inv_map = inv_map or {}
    out, dropped, confirmed, downgraded, esm = [], 0, 0, 0, 0
    guard, no_release = 0, 0
    guard_releases = set()
    key_sort = _fnx.cmp_to_key(dpkg_cmp)
    for f in findings:
        inv = inv_map.get(f.get("host")) or []
        srcs = set(f.get("srcs") or [])
        uname_r = _kernel_release_from_inventory(inv)
        rel, mismatched = authority_release(inv, codename)
        if mismatched:
            guard += 1
            guard_releases.add(rel)
            f["distro_release"] = rel
            if f["confidence"] != CONF_VERIFIED:
                f["confidence"] = CONF_POTENTIAL
            f["evidence"].append(
                "USN cache is for %s, this host reports %s - fix versions are "
                "per release, so the cached rows are not authority for this "
                "host (verify the Ubuntu CVE tracker for %s)" %
                (codename, rel, rel))
            out.append(f)
            continue
        if not rel:
            no_release += 1
        if _is_os_finding(f):
            # OS-level CPE claim: refutable with the OS kernel's fix state.
            # No USN row -> leave to the tracker pass (not-affected verdict).
            ksrc = kernel_flavor_source(uname_r)
            inst_k = kernel_pkg_version(inv) or _uname_to_pkgver(
                f.get("version"))
            fv = fixed.get(f["cve"], {}).get(ksrc)
            if fv:
                non_esm = [v for v in fv if not _is_esm_version(v)]
                if non_esm:
                    fv_min = sorted(non_esm, key=key_sort)[0]
                    if inst_k and dpkg_cmp(inst_k, fv_min) >= 0:
                        dropped += 1
                        f["evidence"].append(
                            "Ubuntu USN: OS kernel source %s fixed in %s "
                            "<= installed kernel %s" % (ksrc, fv_min, inst_k))
                        continue
            out.append(f)
            continue
        inst = f.get("version")
        if f["product"] in KERNEL_PRODUCTS:
            inst = kernel_pkg_version(inv) or _uname_to_pkgver(
                f.get("version"))
        elif not (srcs & DPKG_FAMILY_SRCS):
            # cmdline/pip-discovered product: if the distro ships it, the
            # running binary IS the distro build -> verify via its version
            dpv = _dpkg_version_for(inv, f["product"])
            if dpv:
                inst = dpv
                f["distro_resolved"] = True
                f["evidence"].append("resolved to installed distro package "
                                     "version %s" % inst)
            else:
                out.append(f)      # upstream-managed: version logic stands
                continue
        else:
            inst = _dpkg_version_for(inv, f["product"]) or f.get("version")
        fv_list, used_pkg = None, None
        for pkgc in distro_pkg_candidates(f["product"], uname_r):
            d = fixed.get(f["cve"], {}).get(pkgc)
            if d:
                fv_list, used_pkg = d, pkgc
                break
        if fv_list:
            non_esm = [v for v in fv_list if not _is_esm_version(v)]
            if not non_esm:
                # fix only exists in Ubuntu Pro (ESM): the OSS package is
                # either not affected or needs Pro - not confirmable here
                f["confidence"] = CONF_POTENTIAL
                f["evidence"].append(
                    "Ubuntu fix for %s only in ESM (Pro) - verify the "
                    "Ubuntu CVE tracker" % used_pkg)
                esm += 1
                out.append(f)
                continue
            fv_min = sorted(non_esm, key=key_sort)[0]
            if inst and dpkg_cmp(inst, fv_min) >= 0:
                dropped += 1
                continue     # patched: USN fix version <= installed
            f["confidence"] = CONF_CONFIRMED
            if not f.get("fix_target"):
                f["fix_target"] = fv_min
            f["evidence"].append("Ubuntu USN data: %s fixed in %s (%s)" %
                                 (used_pkg, fv_min, codename))
            confirmed += 1
            out.append(f)
            continue
        if f["confidence"] == CONF_VERIFIED:
            out.append(f)      # live service fingerprint stands
            continue
        f["confidence"] = CONF_POTENTIAL
        f["evidence"].append("No Ubuntu USN covering this CVE+package on %s "
                             "- verify with the Ubuntu CVE tracker" %
                             codename)
        downgraded += 1
        out.append(f)
    if dropped or confirmed or downgraded or esm:
        info("Distro verification (USN, %s): %d patched->dropped, %d "
             "confirmed vulnerable, %d downgraded (%d ESM-only)" %
             (codename, dropped, confirmed, downgraded, esm))
    if guard:
        warn("Release guard: %d finding(s) belong to a host reporting a "
             "different release (%s) than the cached USN data (%s); none of "
             "them was confirmed or dropped from the cached rows" %
             (guard, ", ".join(sorted(guard_releases)), codename))
    if no_release:
        warn("Release guard: %d finding(s) come from a host that reports no "
             "codename, so the cached rows for %s were applied to them as an "
             "assumption" % (no_release, codename))
    return out, True

# ==================== Ubuntu CVE tracker verification (targeted) ===========
# The USN notices endpoint is authoritative for "fixed in version X", but
# it cannot express "not-affected" (e.g. backported fixes, code not built).
# For the small set of high-priority CONFIRMED findings that survive the
# USN pass, the per-CVE tracker (status per release) is consulted - cached
# in tracker_status.json so repeated scans stay offline-fast.
TRACKER_API = "https://ubuntu.com/security/cves/{cve}.json"
TRACKER_CACHE = os.path.join(CACHE_DIR, "tracker_status.json")
TRACKER_DROP_STATUSES = {"not-affected", "dne", "dormant", "ignored",
                         "not-applicable"}
TRACKER_OPEN_STATUSES = {"needed", "deferred", "needs-triage", "pending",
                         "needs-verification"}
TRACKER_MAX_FETCHES = 40
TRACKER_MAX_KERNEL_FETCHES = 12
TRACKER_MAX_UPSTREAM_FETCHES = 64
_TRACKER_LOCK = _threading.Lock()
# not-affected reasons that apply to ANY install (not just the distro build)
TRACKER_PLATFORM_RE = re.compile(
    r"windows|win32|macos|mac os|darwin|android|dos-only", re.I)

def load_tracker_cache():
    d = load_cache(TRACKER_CACHE)
    return d if isinstance(d, dict) else {}

def _save_tracker_cache(d):
    save_cache(TRACKER_CACHE, d)

def tracker_status_for(cve, codename):
    """-> {source: [(status, version)]} for one CVE+release (cached)."""
    with _TRACKER_LOCK:
        cache = load_tracker_cache()
        entry = cache.get(cve)
        if entry and codename in (entry.get("releases") or {}):
            return entry["releases"][codename]
        try:
            raw = http_get(TRACKER_API.format(cve=cve), timeout=45)
            js = json.loads(raw.decode("utf-8", "replace"))
        except Exception as e:
            vlog("tracker fetch %s failed: %s" % (cve, e))
            return None
        rel = {}
        for p in (js.get("packages") or []):
            for st in (p.get("statuses") or []):
                if st.get("release_codename") == codename:
                    rel.setdefault((p.get("name") or "").lower(), []).append(
                        [(st.get("status") or "").lower(),
                         st.get("description") or ""])
        if entry is None:
            entry = {"fetched": _dt.datetime.now().isoformat(
                timespec="seconds"), "releases": {}}
        entry["releases"][codename] = rel
        cache[cve] = entry
        _save_tracker_cache(cache)
        return rel

def _finding_distro_evidence(f):
    if f.get("distro_resolved"):
        return True
    return bool(set(f.get("srcs") or []) & DPKG_FAMILY_SRCS)

def verify_with_tracker(findings, inv_map):
    """Consult the Ubuntu CVE tracker for surviving high-priority confirmed
    findings. Drops findings the tracker marks not-affected/DNE, and
    confirms/drops per released fix versions. The status read is the release
    the finding's host reports, not necessarily the cached one
    (authority_release). Returns (findings, stats)."""
    data = load_distro_cache()
    codename = (data.get("release") or "").lower() if data else \
        local_codename()
    if not codename:
        return findings, None
    inv_map = inv_map or {}
    cand = [f for f in findings
            if _finding_distro_evidence(f) and
            ((f["confidence"] == CONF_CONFIRMED and
              (f.get("kev") or f["score"] >= 7.0)) or
             (f.get("kev") and
              f["confidence"] in (CONF_POTENTIAL, CONF_CONFIRMED)))]
    cand.sort(key=lambda f: (0 if f.get("kev") else 1, -f["score"]))
    kernel = [f for f in cand if f["product"] in KERNEL_PRODUCTS]
    other = [f for f in cand if f["product"] not in KERNEL_PRODUCTS]
    cand = other[:max(TRACKER_MAX_FETCHES - 12, 0)] + \
        kernel[:TRACKER_MAX_KERNEL_FETCHES]
    # upstream-sourced findings (pip/cmdline, no distro package): the
    # tracker's not-affected verdict usually describes the DISTRO build
    # ("uses system brotli") and does NOT apply - EXCEPT platform facts
    # ("Windows-only vulnerability"), which drop any install.
    up_cand = [f for f in findings
               if f["confidence"] == CONF_CONFIRMED and
               not _finding_distro_evidence(f) and
               (f.get("kev") or f["score"] >= 7.0)]
    up_cand.sort(key=lambda f: -f["score"])
    up_cand = up_cand[:TRACKER_MAX_UPSTREAM_FETCHES]
    # OS-level CPE findings (potential): refutable via the OS kernel's
    # tracker verdict; per-CVE kernel JSONs are heavy, so cap tightly
    os_cand = sorted((f for f in findings if _is_os_finding(f)),
                     key=lambda f: -f["score"])[
                         :TRACKER_MAX_KERNEL_FETCHES]
    up_ids = {id(f) for f in up_cand}
    os_ids = {id(f) for f in os_cand}
    cand_ids = {id(f) for f in cand} | up_ids | os_ids
    if not cand_ids:
        return findings, None
    info("Verifying %d finding(s) with the Ubuntu CVE tracker..." %
         len(cand_ids))
    # pre-fetch all needed tracker pages concurrently (cached after run 1).
    # One (cve, release) per finding: a status row for a release the host does
    # not run is not a verdict for it, so the release asked for is the host's.
    needed = sorted({(f["cve"], authority_release(
        inv_map.get(f.get("host")) or [], codename)[0])
        for f in findings if id(f) in cand_ids})
    try:
        with _cf.ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(lambda k: tracker_status_for(k[0], k[1]), needed))
    except Exception as e:
        warn("Tracker prefetch failed: %s" % e)
    out, dropped, confirmed, kept, guard = [], 0, 0, 0, 0
    guard_releases = set()
    for f in findings:
        if id(f) not in cand_ids:
            out.append(f)
            continue
        inv = inv_map.get(f.get("host")) or []
        uname_r = _kernel_release_from_inventory(inv)
        rel_name, mismatched = authority_release(inv, codename)
        if mismatched:
            guard += 1
            guard_releases.add(rel_name)
            f["distro_release"] = rel_name
        is_os = id(f) in os_ids
        inst = f.get("version")
        if f["product"] in KERNEL_PRODUCTS or is_os:
            inst = kernel_pkg_version(inv) or _uname_to_pkgver(
                f.get("version"))
        else:
            inst = _dpkg_version_for(inv, f["product"]) or f.get("version")
        rel = tracker_status_for(f["cve"], rel_name)
        is_up = id(f) in up_ids     # upstream install: limited verdict set
        verdict = None
        if rel:
            srccs = [kernel_flavor_source(uname_r)] if is_os else \
                distro_pkg_candidates(f["product"], uname_r)
            for srcc in srccs:
                entries = rel.get(srcc)
                if not entries:
                    continue
                if is_up:
                    for status, ver in entries:
                        status = (status or "").split("(")[0].strip()
                        if status in TRACKER_DROP_STATUSES and \
                                TRACKER_PLATFORM_RE.search(ver or ""):
                            verdict = ("drop", "%s: %s (%s) - does not "
                                       "apply to this platform" %
                                       (srcc, status, ver))
                            break
                    if verdict:
                        break
                    continue
                drops, releases, opens = [], [], []
                for status, ver in entries:
                    status = (status or "").split("(")[0].strip()
                    if status in TRACKER_DROP_STATUSES:
                        drops.append((status, ver))
                    elif status == "released" and ver:
                        releases.append((status, ver))
                    elif status in TRACKER_OPEN_STATUSES:
                        opens.append((status, ver))
                if drops:
                    verdict = ("drop", "%s: %s on %s" %
                               (srcc, drops[0][0], rel_name))
                    break
                if releases:
                    ver = releases[0][1]
                    if inst and dpkg_cmp(inst, ver) >= 0:
                        verdict = ("drop", "%s released %s (installed %s "
                                   ">= fix)" % (srcc, ver, inst))
                    else:
                        verdict = ("confirm", "%s released %s" %
                                   (srcc, ver))
                    break
                if opens:
                    verdict = ("keep", "%s: fix %s on %s" %
                               (srcc, opens[0][0], rel_name))
                    break
        if verdict and verdict[0] == "confirm" and is_os:
            # OS-level findings stay potential: a vulnerable kernel makes
            # the platform claim credible, but the OS CPE alone never
            # confirms a specific install
            verdict = ("keep", verdict[1] + " (OS-level: potential)")
        if verdict and verdict[0] == "drop":
            dropped += 1
            f["evidence"].append("Ubuntu tracker: %s" % verdict[1])
            continue
        if verdict and verdict[0] == "confirm":
            confirmed += 1
            f["confidence"] = CONF_CONFIRMED
            if not f.get("fix_target"):
                f["fix_target"] = verdict[1].split(" released ")[-1]
            f["evidence"].append("Ubuntu tracker: %s" % verdict[1])
            out.append(f)
            continue
        kept += 1
        if verdict:
            f["evidence"].append("Ubuntu tracker: %s" % verdict[1])
        out.append(f)
    info("Tracker verification: %d dropped (not-affected/patched), %d "
         "confirmed, %d kept" % (dropped, confirmed, kept))
    if guard:
        warn("Release guard (tracker): %d finding(s) were read against the "
             "release their host reports (%s), not the cached one (%s)" %
             (guard, ", ".join(sorted(guard_releases)), codename))
    return out, {"dropped": dropped, "confirmed": confirmed, "kept": kept,
                 "release_guard": guard}

def resolve_cached_tracker_verdicts(findings, inv_map):
    """Findings whose range membership cannot be computed (advisory bounds are
    git commit ids) rest on an assumption about the installed build. Where the
    tracker cache already holds the authoritative status for the release this
    host reports (authority_release), use it - no new fetches - and leave the
    rest stated as unverified rather than as a match."""
    data = load_distro_cache()
    codename = (data.get("release") or "").lower() if data else \
        local_codename()
    if not codename:
        return findings, 0, 0
    cache = load_tracker_cache()
    if not cache:
        return findings, 0, 0
    inv_map = inv_map or {}
    out, dropped, settled = [], 0, 0
    guard, settled_cross = 0, 0
    guard_releases = set()
    for f in findings:
        if f.get("membership") != "unverified":
            out.append(f)
            continue
        if not (set(f.get("srcs") or []) & DPKG_FAMILY_SRCS):
            out.append(f)
            continue
        inv = inv_map.get(f.get("host")) or []
        uname_r = _kernel_release_from_inventory(inv)
        rel_name, mismatched = authority_release(inv, codename)
        if mismatched:
            guard += 1
            guard_releases.add(rel_name)
            f["distro_release"] = rel_name
        srcc = st = ver = None
        for pkgc in distro_pkg_candidates(f["product"], uname_r):
            entry = ((cache.get(f["cve"]) or {}).get("releases") or {}).get(
                rel_name, {}).get(pkgc)
            if entry:
                srcc, st, ver = pkgc, entry[0][0], entry[0][1]
                break
        if not srcc:
            out.append(f)
            continue
        settled += 1
        if mismatched:
            settled_cross += 1
        if f["product"] in KERNEL_PRODUCTS:
            inst = kernel_pkg_version(inv) or _uname_to_pkgver(
                f.get("version"))
        else:
            inst = _dpkg_version_for(inv, f["product"]) or f.get("version")
        if st in TRACKER_DROP_STATUSES:
            dropped += 1
            f["evidence"].append("Ubuntu tracker cache: %s on %s (%s)" %
                                 (st, rel_name, srcc))
            continue
        if st == "released" and ver and dpkg_cmp(inst, ver) >= 0:
            dropped += 1
            f["evidence"].append("Ubuntu tracker cache: fixed in %s on %s "
                                 "<= installed %s" % (ver, rel_name, inst))
            continue
        f["evidence"].append("Ubuntu tracker cache: %s on %s" % (st, rel_name))
        out.append(f)
    if guard:
        warn("Release guard (cached tracker): %d finding(s) are on a host "
             "reporting %s instead of the cached %s; %d of them had rows for "
             "the host's own release in the tracker cache and were settled "
             "from those" % (guard, ", ".join(sorted(guard_releases)), codename,
                             settled_cross))
    return out, dropped, settled

# ======================================= curated detection checks ==========
# detections.json (shipped next to the script) holds extra checks for CVEs
# where version alone is NOT sufficient (e.g. kernel CVEs whose attack path
# requires a specific module/config). Checks are read-only.

def load_detections():
    try:
        with open(DETECTIONS_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None

def _kernel_release_from_inventory(inv):
    for item in inv or []:
        if norm_product(item.get("name")) in KERNEL_PRODUCTS and \
                item.get("src") == "uname" and item.get("version"):
            return item["version"]
    return None

def _kernel_config_opts(uname_r):
    """CONFIG_X -> value from /proc/config.gz or /boot/config-<rel>."""
    import io
    opts = {}
    paths = ["/proc/config.gz", "/boot/config-%s" % (uname_r or ""),
             "/boot/config-%s.gz" % (uname_r or "")]
    for path in paths:
        try:
            if path.endswith(".gz"):
                fh = _gzip.open(path, "rt", errors="replace")
            else:
                fh = open(path, "r", errors="replace")
            with fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("CONFIG_") and "=" in line:
                        k, v = line.split("=", 1)
                        opts[k.strip()] = v.strip()
            if opts:
                return opts
        except Exception:
            continue
    return opts

def _module_loaded(mod):
    try:
        with open("/proc/modules") as fh:
            for line in fh:
                if line.split()[0] == mod:
                    return True
    except Exception:
        pass
    return False

def _run_kernel_check(ck, uname_r):
    """-> 'present' | 'not-exploitable' | 'unknown' for one check dict."""
    ctype = ck.get("type")
    if ctype == "kernel_module":
        mod = ck.get("module") or ""
        cfg = ck.get("config") or ""
        if mod and _module_loaded(mod):
            return "present"
        opts = _kernel_config_opts(uname_r)
        if cfg:
            val = opts.get(cfg)
            if val == "y":
                return "present"          # built into the running kernel
            if val == "m":
                return "not-exploitable"  # module exists but not loaded
            if val == "n":
                return "not-exploitable"
        if opts:
            return "not-exploitable"      # config readable, option absent
        return "unknown"                  # no kernel config available
    if ctype == "command":
        cmd = ck.get("cmd") or ""
        rx = ck.get("expect") or ""
        rc, out, _ = run_cmd(["bash", "-c", cmd], timeout=15)
        if rc == 0 and rx and re.search(rx, out or "", re.M):
            return ck.get("on_match", "present")
        return ck.get("on_miss", "not-exploitable")
    return "unknown"

def apply_detection_checks(findings, inv_map):
    det = load_detections()
    if not det:
        return findings
    checks = det.get("checks") or {}
    if not checks:
        return findings
    out, dropped, gated = [], 0, 0
    for f in findings:
        entry = checks.get(f["cve"])
        if entry and f["product"] in KERNEL_PRODUCTS:
            inv = inv_map.get(f.get("host")) or []
            uname_r = _kernel_release_from_inventory(inv)
            verdicts = [_run_kernel_check(c, uname_r)
                        for c in (entry.get("checks") or [])]
            if verdicts and "not-exploitable" in verdicts:
                dropped += 1
                f["dropped_reason"] = entry.get("note") or ""
                continue
            if verdicts and "unknown" in verdicts:
                gated += 1
                f["confidence"] = CONF_POTENTIAL
                f["evidence"].append("Detection check inconclusive "
                                     "(kernel config unavailable)")
            else:
                f["evidence"].append("Detection check: attack path present "
                                     "(module/config)")
        out.append(f)
    if dropped or gated:
        info("Detection checks: %d findings dropped (attack path absent), "
             "%d downgraded (inconclusive)" % (dropped, gated))
    return out

# ==================================== observation plugins =====================
# The plugin catalog lives in detections.json, the centralized data file. A plugin is a
# read-only local observation: it can confirm what a recorded version string says, or
# settle a claim when the authoritative status for the CVE is already in the cache. It
# does not fetch, does not log in, and does not write to anything it scans. A plugin that
# cannot decide records the manual verification step instead of guessing, which is the
# difference between a speculative claim and an observation.

PLUGIN_KINDS = ("version_identity", "tracker_status", "attack_path",
                "runtime_source", "data_fact", "version_bound")
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "none": 0}

def _memoized(memo, key, fn):
    """Run an observation once per scan, not once per finding."""
    if key not in memo:
        memo[key] = fn()
    return memo[key]

LOCAL_HOST_LABELS = ("local", "localhost")

def plugin_host_is_local(finding, local_host=None):
    """Whether the finding is about the machine the plugin can observe. A plugin that
    reads this machine's state cannot decide a finding about a different host, so a remote
    finding is recorded as cannot-decide rather than as verified by this machine."""
    labels = set(LOCAL_HOST_LABELS) | {platform.node() or "localhost"}
    if local_host:
        labels.add(local_host)
    return finding.get("host") in labels

def plugins_for(product, plugins):
    """Every plugin recorded for this product; the catalog's catch-all entries fill in when
    a product has none of its own. A product can be covered by more than one plugin because
    the observations answer different questions."""
    exact = [p for p in plugins if p.get("product") == product]
    if exact:
        return exact
    return [p for p in plugins if p.get("product") == "*"]

def _upstream_part(v):
    """The upstream version a package name is built from, without packaging decoration:
    epoch, the +dfsg/~dfsg decoration and the distro suffix after a dash are not part of
    the upstream version, so they must not be read as a difference between two builds."""
    s = _strip_epoch(str(v or ""))
    s = s.split("-")[0]
    s = re.sub(r"[+~](dfsg|orig|real|upstream|ds)[0-9.]*", "", s)
    return s.strip()

def _plugin_version_match(observed, recorded):
    """True or False when both sides are versions, None when they cannot be compared.
    Zero-padded segments name the same release (screen's 4.09.01 is 4.9.1), so equality is
    decided by the version order, not by the string."""
    if not observed or not recorded:
        return None
    if not looks_like_version(observed) or not looks_like_version(recorded):
        return None
    a, b = _upstream_part(observed), _upstream_part(recorded)
    if a == b:
        return True
    try:
        return vcmp(a, b) == 0
    except Exception:
        return None

def _memoized(memo, key, fn):
    """Run an observation once per scan, not once per finding."""
    if key not in memo:
        memo[key] = fn()
    return memo[key]

LOCAL_HOST_LABELS = ("local", "localhost")

def plugin_host_is_local(finding, local_host=None):
    """Whether the finding is about the machine the plugin can observe. A plugin that reads
    this machine's state cannot decide a finding about a different host, so a remote finding
    is recorded as cannot-decide rather than as verified by this machine."""
    labels = set(LOCAL_HOST_LABELS) | {platform.node() or "localhost"}
    if local_host:
        labels.add(local_host)
    return finding.get("host") in labels

def run_plugin(pl, finding, inv, local=True, memo=None):
    """Run one read-only observation. Returns (verdict, evidence). The verdict names what
    the observation can actually support: 'settled' only when the plugin is the authority
    for the claim, 'qualifies' when it states a fact that does not decide the fix,
    'cannot-decide' when it cannot say anything."""
    kind = pl.get("kind")
    obs = pl.get("observation") or {}
    memo = memo if memo is not None else {}
    key = pl.get("id")
    settles = bool(pl.get("settles_membership"))
    if kind not in PLUGIN_KINDS:
        return ("cannot-decide",
                "plugin kind '%s' is not a read-only local observation" % kind)
    if not local and kind in ("version_identity", "attack_path", "runtime_source"):
        return ("cannot-decide",
                "the observation runs on this machine, so it cannot decide a finding about "
                "a remote host; the recorded manual verification step is the authority for "
                "a remote finding")
    if kind == "version_identity":
        cmd = obs.get("cmd") or []
        if not isinstance(cmd, list) or not cmd:
            return ("cannot-decide", "no observation command is recorded for this product")
        rc, out, err = _memoized(memo, "cmd:" + str(key),
                                 lambda: run_cmd(cmd, timeout=15))
        if rc == 127:
            return ("cannot-decide",
                    "the program that reports its own version is not installed")
        if rc not in (0, 1):
            return ("cannot-decide", "the observation command exited %d" % rc)
        text = (out or err).strip()
        line = text.split("\n")[0] if text else ""
        # The line must name the product the finding is about. sudo here is sudo-rs, and
        # ca-certificates has no program of its own (openssl answers): a number from a line
        # naming a different product is not this product's version, so it cannot be compared.
        self_name = pl.get("self_name") or ""
        if self_name and self_name.lower() != str(pl.get("product") or "").lower():
            return ("different-program",
                    "the program that answers names itself %s, not %s, so the version it "
                    "reports cannot be attributed to the recorded package (%s)"
                    % (line[:60], pl.get("product") or "?", pl.get("package") or "?"))
        m = re.search(obs.get("pattern") or r"([0-9]+(?:\.[0-9]+)+)", text)
        if not m:
            return ("cannot-decide", "the program answered but stated no version")
        same = _plugin_version_match(m.group(1), finding.get("version") or "")
        if same is None:
            return ("cannot-decide",
                    "the recorded string '%s' is not a version, so it cannot be compared "
                    "with the %s the program reports" % (finding.get("version"),
                                                          m.group(1)))
        return ("match" if same else "mismatch",
                "the program reports %s, the recorded version is %s" %
                (m.group(1), finding.get("version")))
    if kind == "tracker_status":
        cache = _memoized(memo, "tracker_cache", load_tracker_cache)
        data = _memoized(memo, "distro_cache", load_distro_cache)
        cached_release = ((data.get("release") or "").lower() if data
                          else local_codename()) or ""
        rel_name, _mismatched = authority_release(inv, cached_release)
        obs_release = (obs.get("release") or "").lower()
        if obs_release and rel_name and obs_release != rel_name:
            return ("cannot-decide",
                    "the recorded observation is for release %s, this host reports %s, so "
                    "the status recorded there is not authority for this host" %
                    (obs_release, rel_name))
        if not cache or not rel_name:
            return ("cannot-decide", "no cached tracker status for this release")
        entry = ((cache.get(finding.get("cve")) or {}).get("releases") or {}).get(
            rel_name) or {}
        uname_r = _kernel_release_from_inventory(inv)
        for pkgc in distro_pkg_candidates(finding.get("product"), uname_r):
            hit = entry.get(pkgc)
            if hit:
                return (("settled" if settles else "qualifies"),
                        "tracker cache: %s on %s (%s)" % (hit[0][0], rel_name, pkgc))
        return ("cannot-decide",
                "the cache holds no status for %s on %s" % (finding.get("cve"),
                                                             rel_name))
    if kind == "attack_path":
        cves = pl.get("cves") or []
        if cves and finding.get("cve") not in cves:
            return ("cannot-decide",
                    "the catalog records no attack path for this CVE, so nothing can be "
                    "observed for it beyond the version match")
        uname_r = _kernel_release_from_inventory(inv)
        opts = _memoized(memo, "kconfig:" + str(uname_r),
                         lambda: _kernel_config_opts(uname_r))
        if not opts:
            return ("cannot-decide",
                    "no kernel config is readable for this release, so the code path "
                    "cannot be checked")
        mod = obs.get("module") or ""
        if mod and _module_loaded(mod):
            return ("path-present", "module %s is loaded" % mod)
        for cfg in (obs.get("config") or []):
            val = opts.get(cfg)
            if val == "y":
                return ("path-present", "%s is built into the running kernel (y)" % cfg)
            if val == "m":
                return ("path-absent", "%s is modular (m) and not loaded" % cfg)
            if val == "n":
                return ("path-absent", "%s is not enabled (n)" % cfg)
        return ("path-absent",
                "the config option the attack path needs is absent from the running "
                "kernel config")
    if kind == "runtime_source":
        srcs = set(finding.get("srcs") or [])
        want = obs.get("src")
        if want:
            if want in srcs:
                return (("settled" if settles else "qualifies"),
                        "the finding rests on a %s install, which is a fact about what is "
                        "installed, not a verdict about the fix" % want)
            return ("cannot-decide",
                    "the finding does not come from a %s install" % want)
        cmd = obs.get("cmd") or []
        if not isinstance(cmd, list) or not cmd:
            return ("cannot-decide", "no read-only command is recorded")
        rc, out, err = _memoized(memo, "cmd:" + str(key),
                                 lambda: run_cmd(cmd, timeout=15))
        if rc != 0:
            return ("cannot-decide", "the inventory command exited %d" % rc)
        m = re.search(r"([0-9]+(?:\.[0-9]+)+)", out or err)
        if not m:
            return ("cannot-decide", "the inventory command answered but showed no version")
        return (("settled" if settles else "qualifies"),
                "the running build reports %s" % m.group(1))
    if kind == "version_bound":
        # Nothing is observed here beyond whether the claim can be ordered at all. The
        # plugin records that distinction so a report cannot present an unordered bound as
        # a match.
        if finding.get("membership") == "unverified":
            return ("cannot-decide",
                    "the advisory bounds for this finding cannot be ordered against the "
                    "installed version; the authority is the tracker status recorded below")
        return ("orderable", "the bounds for this finding are versions, so membership was "
                             "computed from them rather than assumed")

    # data_fact: the data file itself is the evidence, and it says only what it says.
    path = obs.get("file") or ""
    if not path:
        return ("cannot-decide", "the plugin records no file to read")
    # A plugin path is relative to the directory the data file lives in, so the catalog
    # and its data files stay together when the cache is moved with VSCAN_CACHE_DIR.
    full = path if os.path.isabs(path) else os.path.join(
        os.path.dirname(DETECTIONS_FILE), path)
    try:
        with open(full, "r", encoding="utf-8") as fh:
            data = fh.read()
    except Exception as e:
        return ("cannot-decide", "%s could not be read (%s)" % (path, type(e).__name__))
    cve = finding.get("cve") or ""
    if cve and cve in data:
        return (("settled" if settles else "qualifies"),
                "%s lists %s; the file says it is listed, nothing about this host beyond "
                "the version match" % (path, cve))
    return ("cannot-decide", "%s does not list %s" % (path, cve))

def apply_plugins(findings, inv_map, det=None, local_host=None):
    """Attach the plugin observation to every finding a plugin covers. A plugin settles a
    claim only when its kind can; otherwise the finding stays unverified and the manual
    verification step is recorded with it. Findings about another host are recorded as
    cannot-decide for the kinds that read this machine, because an observation here is not
    an observation there."""
    det = det or load_detections()
    plugins = (det or {}).get("plugins") or []
    stats = {"catalog": len(plugins), "applied": 0, "settled": 0, "qualifies": 0,
             "identity": 0, "mismatch": 0, "different_program": 0,
             "attack_path": 0, "orderable": 0, "cannot": 0, "manual": 0, "remote": 0,
             "by_kind": {}, "by_product": {}, "observations": {},
             "manual_checks": {}, "plugins": {}}
    for pl in plugins:
        stats["plugins"][pl.get("id")] = {
            "product": pl.get("product"), "kind": pl.get("kind"),
            "proves": pl.get("proves") or "",
            "settles_membership": bool(pl.get("settles_membership")),
            "manual_check": pl.get("manual_check") or "",
            "authority": pl.get("authority") or "",
            "observed": pl.get("observed") or {},
            "verified_by_observation": bool(pl.get("verified")),
        }
    if not plugins:
        return findings, stats
    memo = {}
    for f in findings:
        covered = plugins_for(f.get("product"), plugins)
        if not covered:
            continue
        inv = inv_map.get(f.get("host")) or []
        is_local = plugin_host_is_local(f, local_host)
        if not is_local:
            stats["remote"] += 1
        f["plugins"] = []
        for pl in covered:
            verdict, evidence = run_plugin(pl, f, inv, local=is_local, memo=memo)
            stats["applied"] += 1
            kind = pl.get("kind")
            stats["by_kind"][kind] = stats["by_kind"].get(kind, 0) + 1
            entry = {"id": pl.get("id"), "kind": kind, "verdict": verdict,
                     "evidence": evidence,
                     "settles_membership": bool(pl.get("settles_membership")),
                     "manual_check": pl.get("manual_check") or "",
                     "authority": pl.get("authority") or ""}
            f["plugins"].append(entry)
            if verdict == "settled":
                stats["settled"] += 1
                f["verified_by"] = entry["id"]
            elif verdict == "qualifies":
                stats["qualifies"] += 1
            elif verdict in ("match", "mismatch"):
                stats["identity"] += 1
                if verdict == "mismatch":
                    stats["mismatch"] += 1
            elif verdict == "different-program":
                stats["different_program"] += 1
            elif verdict in ("path-present", "path-absent"):
                stats["attack_path"] += 1
            elif verdict == "orderable":
                stats["orderable"] += 1
            else:
                stats["cannot"] += 1
            if SEV_RANK.get(str(f.get("severity")), 0) >= SEV_RANK.get(
                    str(pl.get("severity_floor") or "medium"), 3):
                stats["manual"] += 1
                stats["manual_checks"][entry["id"]] = entry["manual_check"]
            obs = stats["observations"].setdefault(
                entry["id"], {"date": _dt.date.today().isoformat(), "verdicts": {}})
            obs["verdicts"][verdict] = obs["verdicts"].get(verdict, 0) + 1
        stats["by_product"][f.get("product")] = stats["by_product"].get(
            f.get("product"), 0) + 1
    for pid, obs in stats["observations"].items():
        entry = stats["plugins"].get(pid)
        if entry:
            entry["verdicts"] = obs["verdicts"]
            entry["observed_date"] = obs["date"]
    return findings, stats

def plugin_line(stats, scope="this machine"):
    """Honest statement of what the plugin layer could and could not decide."""
    if not stats or not stats.get("applied"):
        return None
    return ("Plugin observations (read-only, %s): %d plugins in the catalog, %d applied to "
            "findings - settled by an authority %d, stated as a fact that cannot decide the "
            "fix %d, version identity %d (%d did not match the recorded string, %d came "
            "from a program that names itself a different product), attack path %d, bounds "
            "orderable %d, could not decide %d; %d findings are about another host where an "
            "observation on this machine cannot stand as evidence; %d medium-and-above "
            "findings carry the manual verification step recorded in the data file"
            % (scope, stats.get("catalog", 0), stats.get("applied", 0),
               stats.get("settled", 0), stats.get("qualifies", 0),
               stats.get("identity", 0), stats.get("mismatch", 0),
               stats.get("different_program", 0), stats.get("attack_path", 0),
               stats.get("orderable", 0), stats.get("cannot", 0),
               stats.get("remote", 0), stats.get("manual", 0)))


def update_cve_data(stats, det):
    """Write what the plugins observed into the centralized data file. Only the observed
    block of an existing plugin is updated, and a product with speculative findings but no
    plugin is added as an unverified entry so the next run has it. Nothing already recorded
    as verified is changed, and no entry is written as verified unless the observation ran."""
    if not det or not stats:
        return 0, 0
    plugins = det.get("plugins") or []
    updated, added = 0, 0
    for pid, entry in (stats.get("observations") or {}).items():
        for pl in plugins:
            if pl.get("id") != pid:
                continue
            obs = pl.setdefault("observed", {})
            obs["last_run"] = entry["date"]
            obs["verdicts"] = entry["verdicts"]
            updated += 1
            break
    seen = {pl.get("product") for pl in plugins}
    for product, n in (stats.get("by_product") or {}).items():
        if product in seen:
            continue
        plugins.append({
            "id": "%s-plugin-added-by-run" % product,
            "product": product,
            "kind": "tracker_status",
            "observation": {"cache": "vscan2026_data/tracker_status.json",
                            "release": det.get("manual_verification", {}).get(
                                "release", "")},
            "proves": "the authoritative fix status for the CVE; nothing else",
            "settles_membership": True,
            "severity_floor": "medium",
            "manual_check": "added by a run on %s because this product produced "
                            "speculative findings and had no plugin. The status still has "
                            "to be read on the tracker page for the source package."
                            % _dt.date.today().isoformat(),
            "authority": "https://ubuntu.com/security/cves/<CVE>.json",
            "observed": {"date": _dt.date.today().isoformat(),
                         "speculative_findings_for_this_product": n},
            "verified": False,
        })
        added += 1
    det["plugins"] = plugins
    return updated, added

# ==================================== confidence levels ===================
CONF_VERIFIED = "verified"      # live service fingerprint shows vulnerable ver
CONF_CONFIRMED = "confirmed"    # installed package/kernel version in range
CONF_POTENTIAL = "potential"    # OS CPE, wildcard-version CPE, indirect only
CONF_RANK = {CONF_VERIFIED: 0, CONF_CONFIRMED: 1, CONF_POTENTIAL: 2}

# CPE vendors that denote a distro packager; the product they package can
# only match a host actually running that distro (kills cross-distro FPs).
DISTRO_VENDORS = {
    "debian": "debian", "canonical": "ubuntu", "ubuntu": "ubuntu",
    "redhat": "rhel", "suse": "suse", "opensuse": "suse",
    "alpine": "alpine", "oracle": "ol", "rocky": "rocky",
    "almalinux": "almalinux", "fedora": "fedora", "kali": "kali",
    "arch": "arch", "openwrt": "openwrt",
}
DISTRO_OS_PRODUCTS = {
    "debian_linux", "ubuntu_linux", "enterprise_linux", "rhel",
    "suse_linux", "opensuse", "alpine_linux", "oracle_linux", "ol",
    "rocky_linux", "almalinux", "fedora", "kali_linux", "arch_linux",
    "openwrt",
}

def _entry_bounded(p):
    """True when the product entry pins versions (explicit range or a
    concrete CPE version). Wildcards ('*', '-') with no bounds are the
    NVD/CNA 'dependency context' noise that caused version-only FPs."""
    if (p.get("start_inc") or p.get("start_exc") or
            p.get("end_inc") or p.get("end_exc")):
        return True
    return (p.get("version") or "*") not in ("*", "-", "")

def _range_str(p):
    ver = p.get("version") or "*"
    if ver not in ("*", "-", ""):
        return "= " + ver
    lo = p.get("start_inc") or p.get("start_exc")
    hi = p.get("end_inc") or p.get("end_exc")
    return "[%s%s, %s%s)" % ("[" if p.get("start_inc") or lo else "(",
                             lo or "", hi or "", "]" if p.get("end_inc")
                             else ")")

def _host_distro_ids(inventory):
    ids = set()
    for item in inventory:
        if item.get("src") == "osrelease-id" and item.get("name"):
            ids.add(re.sub(r"[^0-9a-z]+", "", item["name"].lower()))
    return ids

def _vendor_gate(p, host_distro):
    """False when a distro-packager CPE cannot apply to this host."""
    vendor = (p.get("vendor") or "").strip().lower()
    expected = DISTRO_VENDORS.get(vendor)
    if not expected:
        return True
    if norm_product(p.get("product")) in DISTRO_OS_PRODUCTS:
        return True          # OS product itself (OS pathway / kernel rules)
    if not host_distro:
        return True          # host OS unknown: allow (confidence unchanged)
    return expected in host_distro

def build_product_index(records):
    idx = {}
    for cid, rec in records.items():
        for p in rec["products"]:
            key = norm_product(p["product"])
            if not key:
                continue
            idx.setdefault(key, []).append(cid)
    return idx

def match_findings(records, inventory, kev_map, host_label):
    """Match inventory items against CVE records. Returns findings list."""
    kev = kev_map or {}
    idx = build_product_index(records)
    host_distro = _host_distro_ids(inventory)
    findings = {}
    # ---- direct product matches (applications + Linux kernel) ----
    for item in inventory:
        key = norm_product(item["name"])
        if not key or key not in idx:
            continue
        if not item.get("version"):
            continue            # a service with no version cannot confirm
        for cid in idx[key]:
            rec = records.get(cid) or {}
            # Record-level rule: if the advisory pins ANY product version,
            # wildcard/unbounded entries are dependency context (e.g. a CNA
            # listing o:linux:linux_kernel or a:docker:docker without
            # bounds) and must be ignored entirely - this is what caused
            # version-only false positives like Zammad CVEs matching the
            # kernel. Records that pin nothing at all degrade to POTENTIAL.
            rec_has_bounds = any(_entry_bounded(q)
                                for q in rec.get("products") or [])
            entries = []
            for p in rec["products"]:
                if norm_product(p["product"]) != key:
                    continue
                if p["ptype"] not in ("a", "o"):
                    continue
                if key in KERNEL_PRODUCTS and p.get("vendor") not in (
                        "linux", "", "n/a"):
                    continue     # kernel needs the linux:linux_kernel vendor
                if p["ptype"] == "o" and key not in KERNEL_PRODUCTS:
                    continue     # other OS CPEs are handled by the OS pathway
                if not _vendor_gate(p, host_distro):
                    vlog("vendor gate: %s (vendor=%s) skipped for host %s" %
                         (key, p.get("vendor"), host_label))
                    continue
                if rec_has_bounds and not _entry_bounded(p):
                    continue     # wildcard noise on a pinned advisory
                entries.append(p)
            if not entries:
                continue
            use, unbounded_only = entries, not rec_has_bounds
            for p in use:
                ver_for_match = item["version"]
                if key in KERNEL_PRODUCTS:
                    # Distro kernel strings (7.0.0-44-generic) cannot be
                    # compared against upstream ranges: the ABI suffix
                    # carries backported fixes. Compare only the upstream
                    # base and degrade CONFIRMED to POTENTIAL (USN data
                    # re-confirms real ones later).
                    ver_for_match = kernel_base_version(item["version"])
                inr = version_in_range(
                    ver_for_match,
                    p.get("start_inc"), p.get("start_exc"),
                    p.get("end_inc"), p.get("end_exc"),
                    concrete=(p.get("version") or "*"))
                if inr is False:
                    continue
                if item["src"].endswith("banner") or item["src"].startswith(
                        "probe"):
                    conf = CONF_VERIFIED
                else:
                    conf = CONF_CONFIRMED
                if unbounded_only:
                    conf = CONF_POTENTIAL
                if key in KERNEL_PRODUCTS and conf == CONF_CONFIRMED:
                    conf = CONF_POTENTIAL
                # inr is None when the bounds cannot be ordered against the
                # installed version (git commit ids, or a version string that
                # is not a version). The advisory does pin this product, but
                # membership is not verifiable here - say so instead of
                # presenting it as a computed match.
                bounds = [b for b in (p.get("start_inc"), p.get("start_exc"),
                                      p.get("end_inc"), p.get("end_exc"),
                                      p.get("version")) if b]
                hash_bounds = any(is_commit_hash(b) for b in bounds)
                note, membership = "", "computed"
                if inr is None:
                    conf = CONF_POTENTIAL
                    membership = "unverified"
                    note = ("; membership not verifiable: advisory bounds are "
                            "git commit ids, which have no order against a "
                            "released version" if hash_bounds else
                            "; installed string is not a version")
                fix_target = p.get("end_exc") or (
                    "newer than " + p["end_inc"] if p.get("end_inc")
                    else None)
                reason = ("%s:%s %s; installed %s (%s)" %
                          (p.get("vendor") or "?", p.get("product"),
                           _range_str(p), item["version"], item["src"]) +
                          ("; advisory does not pin versions (wildcard CPE)"
                           " - verify manually" if unbounded_only else "") +
                          ("; distro kernel ABI - upstream range match only"
                           if key in KERNEL_PRODUCTS and
                           conf == CONF_POTENTIAL else "") + note)
                _add_finding(findings, cid, rec, key, item, conf, host_label,
                             reason, fix_target, membership=membership)
    # ---- OS/distro CPE matches -> potential, filtered to >=7 or KEV ----
    os_keys = set()
    for item in inventory:
        if item["src"] not in ("osrelease", "osrelease-id"):
            continue
        n = re.sub(r"[^0-9a-z]+", " ", (item["name"] or "").lower()).strip()
        for token in n.split():
            if token in OS_CPE:
                for (vendor, product) in OS_CPE[token]:
                    os_keys.add((vendor, product, item["version"]))
    if os_keys:
        for cid, rec in records.items():
            if float(rec["score"] or 0) < 7.0 and not rec["kev"]:
                continue
            for p in rec["products"]:
                if p["ptype"] != "o":
                    continue
                for (vendor, product, dver) in os_keys:
                    if norm_product(p["product"]) != norm_product(product):
                        continue
                    if vendor != p["vendor"]:
                        continue
                    if not dver:
                        continue
                    inr = version_in_range(
                        dver,
                        p.get("start_inc"), p.get("start_exc"),
                        p.get("end_inc"), p.get("end_exc"),
                        concrete=(p.get("version") or "*"))
                    if inr is False:
                        continue
                    bounds = [b for b in (p.get("start_inc"),
                                          p.get("start_exc"),
                                          p.get("end_inc"), p.get("end_exc"),
                                          p.get("version")) if b]
                    mem = "computed" if inr else "unverified"
                    note = "" if inr else ("; membership not verifiable: "
                                           "advisory bounds are git commit ids"
                                           if any(is_commit_hash(b)
                                                  for b in bounds)
                                           else "; distro version string is not "
                                                "a version")
                    _add_finding(findings, cid, rec,
                                 norm_product(product),
                                 {"name": product, "version": dver,
                                  "src": "osrelease",
                                  "evidence": "OS: %s %s detected" %
                                  (product, dver)},
                                 CONF_POTENTIAL, host_label,
                                 "OS CPE %s:%s %s (distro %s)%s" %
                                 (vendor, product, _range_str(p), dver, note),
                                 p.get("end_exc") or (
                                     "newer than " + p["end_inc"]
                                     if p.get("end_inc") else None),
                                 membership=mem)
    return list(findings.values())

def _add_finding(findings, cid, rec, product_key, item, conf, host_label,
                 reason="", fix_target=None, membership="computed"):
    key = (cid, product_key, host_label)
    f = findings.get(key)
    evidence = item.get("evidence") or ("%s %s" % (item["name"],
                                                   item["version"]))
    if f is None:
        findings[key] = {
            "cve": cid,
            "score": float(rec.get("score") or 0.0),
            "severity": rec.get("severity") or score_to_sev(
                rec.get("score") or 0.0),
            "vector": rec.get("vector") or "",
            "desc": rec.get("desc") or "",
            "published": rec.get("published") or "",
            "refs": rec.get("refs") or [],
            "kev": bool(rec.get("kev")),
            "kev_due": rec.get("kev_due"),
            "kev_action": rec.get("kev_action"),
            "ransomware": rec.get("ransomware"),
            "product": product_key,
            "version": item.get("version") or "",
            "host": host_label,
            "confidence": conf,
            "evidence": [evidence],
            "match_reason": reason,
            "fix_target": fix_target,
            "srcs": [item.get("src") or ""],
            "membership": membership,
        }
        if rec.get("kev"):
            findings[key]["kev"] = True
            findings[key]["kev_due"] = rec.get("kev_due")
            findings[key]["kev_action"] = rec.get("kev_action")
            findings[key]["ransomware"] = rec.get("ransomware")
        return
    if CONF_RANK[conf] < CONF_RANK[f["confidence"]]:
        f["confidence"] = conf
        f["version"] = item.get("version") or f["version"]
        if reason:
            f["match_reason"] = reason
        if fix_target and not f.get("fix_target"):
            f["fix_target"] = fix_target
    if evidence not in f["evidence"]:
        f["evidence"].append(evidence)
    src = item.get("src") or ""
    if src and src not in f["srcs"]:
        f["srcs"].append(src)

def apply_kev(records, kev_json):
    """Merge CISA KEV metadata into NVD-derived records."""
    if not kev_json:
        return records
    cnt = 0
    for v in kev_json.get("vulnerabilities", []) or []:
        cid = v.get("cveID") or ""
        if cid not in records:
            continue
        records[cid]["kev"] = True
        records[cid]["kev_due"] = v.get("dueDate")
        records[cid]["kev_added"] = v.get("dateAdded")
        records[cid]["kev_action"] = v.get("requiredAction")
        records[cid]["ransomware"] = v.get("knownRansomwareCampaignUse")
        cnt += 1
    info("Merged %d KEV entries onto the 2026 CVE dataset" % cnt)
    return records

def eol_findings(inventory, host_label):
    """Bundled EOL/lifecycle seed rules (offline bootstrap section)."""
    out = []
    for item in inventory:
        key = norm_product(item["name"])
        if not key or not item.get("version"):
            continue
        for rule in SEED_EOL:
            if rule["product"] == key:
                try:
                    if vcmp(item["version"], rule["below"]) < 0:
                        out.append({
                            "product": key,
                            "version": item["version"],
                            "label": rule["label"],
                            "note": rule["note"],
                            "host": host_label,
                            "evidence": item.get("evidence") or "",
                            "src": item["src"],
                        })
                except Exception:
                    pass
    return out
# ==================================================== priority + report =====
def priority_bucket(f):
    """P0 act-now (KEV + confirmed) / P1 / P2 / P3."""
    if f["kev"] and f["confidence"] in (CONF_VERIFIED, CONF_CONFIRMED):
        return "P0"
    if f["confidence"] == CONF_VERIFIED:
        return "P1" if f["score"] >= 7 else "P2"
    if f["score"] >= 9.0 and f["confidence"] == CONF_CONFIRMED:
        return "P1"
    if f["kev"]:
        return "P1"
    if f["score"] >= 7.0:
        return "P1" if f["confidence"] == CONF_CONFIRMED else "P2"
    return "P3"

HEX40 = re.compile(r"^[0-9a-f]{40}$")

def _fmt_target(t):
    """Fix targets that are upstream commit hashes (common for kernel
    advisories) need different wording than version numbers: a commit id has no
    order against a released build, so the plan can only say the build must
    contain that commit."""
    if t and COMMIT_HASH.match(t):
        return ("a build containing upstream fix commit %s (commit ids cannot "
                "be ordered against a released build - confirm the running "
                "revision contains it)" % t)
    return t

def mitigation_steps(f):
    """Concrete remediation/mitigation steps for one finding."""
    steps = []
    prod = f["product"]
    if f.get("kev_action"):
        steps.append("CISA KEV required action: %s" % f["kev_action"])
    if f.get("kev_due"):
        steps.append("KEV remediation deadline: %s (act before it)" %
                     f["kev_due"])
    tgt = f.get("fix_target")
    if tgt:
        if COMMIT_HASH.match(tgt):
            steps.append("Update %s to a build containing upstream fix commit "
                         "%s; a commit id cannot be ordered against the "
                         "installed build, so confirm the running revision "
                         "contains it before treating this as patched." %
                         (prod, tgt))
        else:
            steps.append("Update %s to %s or later - the advisory marks earlier "
                         "versions vulnerable." % (prod, _fmt_target(tgt)))
    elif f.get("match_reason") and "wildcard CPE" in f["match_reason"]:
        steps.append("The advisory does not pin versions for %s; verify the "
                     "installed version against the advisory manually." %
                     prod)
    if f.get("membership") == "unverified":
        steps.append("Range membership was not computable for this finding "
                     "(advisory bounds are git commit ids, or the installed "
                     "string is not a version): verify against the vendor "
                     "advisory or the Ubuntu CVE tracker before acting.")
    if f.get("refs"):
        steps.append("Vendor fix / advisory: %s" % f["refs"][0])
    steps.append("Until patched, mitigate exposure: restrict network access "
                 "to the affected service, enable logging/monitoring, and "
                 "watch for exploitation attempts.")
    return steps

def mitigation_key(f):
    """Group findings by the concrete action that resolves them."""
    if f.get("fix_target"):
        return ("upgrade", f["product"])
    if f.get("kev_action"):
        return ("kev-action", (f["kev_action"] or "")[:100])
    return ("manual-review", f["product"])

def mitigation_groups(findings):
    """Aggregate findings into ranked mitigation groups. Rank = summed
    weighted severity (CVSS x confidence, KEV bonus) - i.e. how much pain
    each single action resolves."""
    conf_w = {CONF_VERIFIED: 1.0, CONF_CONFIRMED: 0.85, CONF_POTENTIAL: 0.35}
    groups = {}
    for f in findings:
        kind, key = mitigation_key(f)
        g = groups.setdefault((kind, key), {
            "kind": kind, "key": key, "count": 0, "p0": 0, "p1": 0,
            "max_score": 0.0, "weight": 0.0, "targets": set(),
            "cves": [], "hosts": set()})
        g["count"] += 1
        pb = priority_bucket(f)
        if pb == "P0":
            g["p0"] += 1
        elif pb == "P1":
            g["p1"] += 1
        g["max_score"] = max(g["max_score"], float(f["score"] or 0))
        g["weight"] += float(f["score"] or 0) * conf_w.get(
            f["confidence"], 0.35) + (5.0 if f["kev"] else 0.0)
        if f.get("fix_target"):
            g["targets"].add(f["fix_target"])
        g["cves"].append(f["cve"])
        g["hosts"].add(f["host"])
    for g in groups.values():
        g["cves"] = sorted(set(g["cves"]))
        g["hosts"] = sorted(g["hosts"])
        g["targets"] = sorted(g["targets"])
    return sorted(groups.values(),
                  key=lambda g: (-g["weight"], -g["p0"], -g["count"]))

def mitigation_label(g):
    if g["kind"] == "upgrade":
        tgt = ", ".join(_fmt_target(t) for t in g["targets"][:4]) + (
            "..." if len(g["targets"]) > 4 else "")
        return "Upgrade <b>%s</b>%s%s" % (esc(g["key"]),
                                          " to the fixed release(s): " if
                                          g["targets"] else "",
                                          esc(tgt) if g["targets"] else
                                          " (check advisories for version)")
    if g["kind"] == "kev-action":
        return "CISA KEV required action: <b>%s</b>" % esc(g["key"])
    return "Manually verify <b>%s</b> installations against advisories" % \
        esc(g["key"])

def finding_sort_key(f):
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    return (order.get(priority_bucket(f), 4), -float(f["score"] or 0),
            f["cve"])

def json_report(findings, eols, services, meta):
    plan = [{
        "action": mitigation_label(g).replace("<b>", "").replace("</b>", ""),
        "kind": g["kind"], "resolves": g["count"], "p0": g["p0"],
        "p1": g["p1"], "max_cvss": g["max_score"], "weight": round(
            g["weight"], 2),
        "cves": g["cves"][:25], "hosts": g["hosts"],
    } for g in mitigation_groups(findings)]
    return {
        "tool": APP_NAME, "version": APP_VER, "generated": _dt.datetime.now(
            ).isoformat(),
        "target": meta.get("target", ""),
        "credential_source": meta.get("credential_source", ""),
        "feed_stats": meta.get("feed_stats", {}),
        "cache_line": meta.get("cache_line", ""),
        "membership_line": meta.get("membership_line", ""),
        "plugin_line": meta.get("plugin_line", ""),
        "plugin_stats": meta.get("plugin_stats", {}),
        "manual_verification": meta.get("manual_verification", {}),
        "services": services,
        "eol_lifecycle": eols,
        "findings": sorted(findings, key=finding_sort_key),
        "counts": count_by_bucket(findings),
        "mitigation_plan": plan,
    }

def count_by_bucket(findings):
    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in findings:
        counts[priority_bucket(f)] = counts.get(priority_bucket(f), 0) + 1
    return counts

CSS = """
body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1420;color:#e7ecf5}
.wrap{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:20px;margin:26px 0 8px;border-bottom:1px solid #2c3547;padding-bottom:6px}
.sub{color:#9aa7bd;font-size:13px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}
.card{flex:1;min-width:150px;background:#161d2c;border:1px solid #2c3547;border-radius:10px;padding:14px 16px}
.card .num{font-size:30px;font-weight:700}
.p0{color:#ff5d5d}.p1{color:#ff9d45}.p2{color:#ffd166}.p3{color:#8ecf6e}
table{width:100%;border-collapse:collapse;font-size:14px}
th{background:#1a2336;text-align:left;padding:8px 10px;position:sticky;top:0}
td{padding:8px 10px;border-top:1px solid #232c40;vertical-align:top}
tr:hover td{background:#141b2b}
.badge{padding:2px 8px;border-radius:6px;font-weight:700;font-size:12px;white-space:nowrap}
.b-kev{background:#3d1a1a;color:#ff8080;border:1px solid #7f2626}
.b-ver{background:#153a2a;color:#7fe0a8;border:1px solid #1f5f42}
.b-con{background:#153043;color:#7fc4e0;border:1px solid #1f4a63}
.b-pot{background:#332d15;color:#e0c67f;border:1px solid #5f5526}
.evi{color:#9aa7bd;font-size:12px;font-family:monospace}
input#flt{padding:8px 10px;width:260px;background:#161d2c;color:#e7ecf5;border:1px solid #2c3547;border-radius:6px}
.note{background:#161d2c;border-left:4px solid #3f6fbf;padding:10px 14px;margin:10px 0;font-size:14px}
details{margin:6px 0}summary{cursor:pointer}
a{color:#7fc4e0}
.small{font-size:12px;color:#8b96ab}
.tabs{display:flex;gap:4px;margin:18px 0 0;flex-wrap:wrap}
button.tab{background:#161d2c;color:#e7ecf5;border:1px solid #2c3547;border-bottom:none;padding:8px 16px;border-radius:8px 8px 0 0;cursor:pointer;font-size:14px}
button.tab.active{background:#1a2336;font-weight:700;color:#fff}
.tabc{display:none;border:1px solid #2c3547;border-radius:0 8px 8px 8px;padding:14px;background:#101725}
.tabc.active{display:block}
details.mit{font-size:13px}
details.mit summary{cursor:pointer;color:#7fc4e0;font-weight:600}
details.mit li{margin:3px 0}
"""

JS = """
function applyFilter(){var q=document.getElementById('flt').value.toLowerCase();
var rows=document.querySelectorAll('tr[data-flt]');
for(var i=0;i<rows.length;i++){rows[i].style.display=
(rows[i].getAttribute('data-flt').indexOf(q)>=0)?'':'none';}}
function showTab(id,btn){var cs=document.getElementsByClassName('tabc');
for(var i=0;i<cs.length;i++){cs[i].className='tabc'+
(cs[i].id===id?' active':'');}
var bs=document.getElementsByClassName('tab');
for(var i=0;i<bs.length;i++){bs[i].className='tab'+
(bs[i].getAttribute('data-tab')===id?' active':'');}}
"""

def esc(s):
    return _html.escape(str(s or ""), quote=True)

def sev_badge(f):
    conf = f["confidence"]
    cls = {"verified": "b-ver", "confirmed": "b-con",
           "potential": "b-pot"}.get(conf, "b-pot")
    label = {"verified": "VERIFIED (service)", "confirmed": "CONFIRMED (pkg)",
             "potential": "POTENTIAL (OS)"}.get(conf, conf.upper())
    b = '<span class="badge %s">%s</span>' % (cls, esc(label))
    if f.get("kev"):
        b += ' <span class="badge b-kev">KEV EXPLOITED</span>'
    return b

def plugin_table_rows(stats):
    """The catalog as it stands: what each read-only observation can prove, what it
    actually read on this machine, what it decided this run, and the manual verification
    step recorded for medium-and-above findings."""
    pl = (stats or {}).get("plugins") or {}
    rows = []
    for pid in sorted(pl):
        p = pl[pid]
        obs = p.get("observed") or {}
        obs_txt = "; ".join("%s=%s" % (k, obs[k]) for k in sorted(obs) if k != "date")
        verdicts = p.get("verdicts") or {}
        v_txt = ", ".join("%s=%d" % (k, verdicts[k]) for k in sorted(verdicts)) or "-"
        rows.append(
            '<tr><td>%s</td><td>%s</td><td class="evi">%s</td>'
            '<td class="evi">%s</td><td class="evi">%s</td><td class="evi">%s</td>'
            '<td class="evi">%s</td></tr>' % (
                esc(pid), esc(p.get("product") or "?"),
                esc(p.get("proves") or ""), esc(obs_txt or "nothing read"),
                esc(v_txt), esc(p.get("authority") or ""),
                esc(p.get("manual_check") or "")))
    return "".join(rows)

def manual_verification_html(mv):
    """The measured results of checking speculative findings against the authority."""
    if not mv:
        return ""
    blocks = []
    for key in sorted(mv):
        val = mv[key]
        if isinstance(val, dict):
            detail = "<br>".join("<b>%s</b>: %s" % (esc(k), esc(val[k]))
                                 for k in sorted(val))
        else:
            detail = esc(val)
        blocks.append('<div class="note"><b>%s</b><br>%s</div>' % (esc(key), detail))
    return "".join(blocks)


def plugin_badge(f):
    """The read-only observation recorded for this finding, by plugin kind. A plugin
    that could not decide is shown as could-not-decide, not as a verdict."""
    pl = f.get("plugins") or []
    if not pl:
        return ""
    rows = []
    for p in pl:
        rows.append("<span class=\"small\">%s: %s</span>" % (
            esc(p.get("kind") or "?"), esc(p.get("verdict") or "?")))
    return "<br>".join(rows)


def build_html_report(findings, eols, services, meta):
    counts = count_by_bucket(findings)
    kev_n = len([f for f in findings if f["kev"]])
    ver_n = len([f for f in findings if f["confidence"] == CONF_VERIFIED])
    gen = _dt.datetime.now().strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for f in sorted(findings, key=finding_sort_key):
        flt = (f["cve"] + " " + f["product"] + " " + f["host"] + " " +
               f["severity"] + " " + f["confidence"]).lower()
        refs = ""
        for r in (f.get("refs") or [])[:4]:
            refs += '<a href="%s">%s</a><br>' % (esc(r), esc(r))
        rows.append(
            '<tr data-flt="%s"><td><span class="badge b-kev">%s</span></td>'
            '<td><a href="https://nvd.nist.gov/view/vuln/detail?'
            'vulnId=%s">%s</a><br><span class="small">%s</span></td>'
            '<td>%s %s</td><td>%s</td><td><span class="p%s">%s '
            '(%.1f)</span></td><td>%s</td><td>%s</td>'
            '<td><details class="mit"><summary>How to fix</summary>'
            '<ul>%s</ul></details>'
            '<div class="evi">%s</div><div class="evi">%s</div>'
            '</td></tr>' % (
                esc(flt), esc(priority_bucket(f)), esc(f["cve"]),
                esc(f["cve"]), esc((f.get("published") or "")[:10]),
                esc(f["host"]), esc(f["product"]),
                esc(f["version"] or "?"), priority_bucket(f)[1:].lower(),
                esc(f["severity"]), float(f["score"] or 0.0), sev_badge(f),
                plugin_badge(f),
                "".join("<li>%s</li>" % esc(s) for s in mitigation_steps(f)),
                esc(f.get("match_reason") or ""),
                esc(" | ".join(f["evidence"][:2]))))
    detail_blocks = []
    for f in sorted(findings, key=finding_sort_key)[:60]:
        if f["confidence"] == CONF_POTENTIAL and f["score"] < 7.0:
            continue
        action = f.get("kev_action") or ""
        due = f.get("kev_due") or ""
        refs = "".join('<li><a href="%s">%s</a></li>' % (esc(r), esc(r))
                       for r in (f.get("refs") or [])[:5])
        detail_blocks.append(
            "<details><summary><b>%s</b> &mdash; %s (%s, %s)</summary>"
            "<div class='note'><b>What:</b> %s</div>"
            "<div class='note'><b>Why here:</b> %s</div>"
            "%s%s<div class='note'><b>References:</b><ul>%s</ul></div>"
            "</details>" % (
                esc(f["cve"]), esc(f["product"]), esc(f["host"]),
                esc(f["severity"]), esc(f["desc"] or
                    "No description in feed."),
                esc(" | ".join(f["evidence"][:3])),
                ('<div class="note"><b>KEV required action:</b> %s'
                 '<br><b>KEV remediation due:</b> %s</div>'
                 % (esc(action), esc(due))) if action else "",
                ('<div class="note"><b>Used in ransomware campaigns: '
                 'yes</b></div>') if f.get("ransomware") == "Known" else "",
                refs or "<li>n/a</li>"))
    eol_rows = "".join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            esc(e["product"]), esc(e["version"]), esc(e["label"]),
            esc(e["note"])) for e in eols)
    svc_rows = "".join(
        '<tr><td>%d</td><td>%s</td><td>%s</td></tr>' % (
            s.get("port", 0), esc(s.get("service", "?")),
            esc("; ".join("%s %s" % (p[0], p[1]) for p in
                          s.get("products", [])[:3]) or
            esc(s.get("note", "no version banner")))) for s in services)
    fs = meta.get("feed_stats", {})
    cache_line = meta.get("cache_line") or ""
    mline = meta.get("membership_line") or ""
    if mline:
        cache_line = (cache_line + "<br>" + esc(mline)) if cache_line \
            else esc(mline)
    pline = meta.get("plugin_line") or ""
    if pline:
        cache_line = (cache_line + "<br>" + esc(pline)) if cache_line \
            else esc(pline)
    plan_rows = []
    for rank, g in enumerate(mitigation_groups(findings), 1):
        sample = ", ".join(g["cves"][:6]) + (
            " ..." if len(g["cves"]) > 6 else "")
        plan_rows.append(
            '<tr><td>#%d</td><td>%s</td><td>%d</td>'
            '<td><span class="p0">%d</span> / <span class="p1">%d</span>'
            '</td><td>%.1f</td><td>%.0f</td><td class="evi">%s</td>'
            '<td class="evi">%s</td></tr>' % (
                rank, mitigation_label(g), g["count"], g["p0"], g["p1"],
                g["max_score"], g["weight"], esc(sample),
                esc(", ".join(g["hosts"][:3]))))
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>vscan2026 report &mdash; %s</title><style>%s</style></head><body>
<div class="wrap">
<h1>vscan2026 &mdash; Vulnerability Report</h1>
<div class="sub">Target: %s &nbsp;&bull;&nbsp; Generated: %s &nbsp;&bull;&nbsp;
Tool: vscan2026 v%s &nbsp;&bull;&nbsp; Mode: read-only defensive scan
&nbsp;&bull;&nbsp; CVEs loaded: %d &nbsp;&bull;&nbsp; KEV entries: %d
<br>%s</div>
<div class="cards">
<div class="card"><div class="num">%d</div><div>Total findings</div></div>
<div class="card"><div class="num p0">%d</div><div>P0 &mdash; act now (KEV)</div></div>
<div class="card"><div class="num p1">%d</div><div>P1 &mdash; high priority</div></div>
<div class="card"><div class="num p2">%d</div><div>P2 &mdash; scheduled</div></div>
<div class="card"><div class="num p3">%d</div><div>P3 &mdash; monitor</div></div>
<div class="card"><div class="num">%d</div><div>EOL/lifecycle risks</div></div>
</div>
<div class="tabs">
<button class="tab active" data-tab="t-findings" onclick="showTab('t-findings',this)">Findings</button>
<button class="tab" data-tab="t-mitigation" onclick="showTab('t-mitigation',this)">Mitigation plan</button>
<button class="tab" data-tab="t-plugins" onclick="showTab('t-plugins',this)">Observation plugins</button>
<button class="tab" data-tab="t-services" onclick="showTab('t-services',this)">Services</button>
<button class="tab" data-tab="t-eol" onclick="showTab('t-eol',this)">EOL / lifecycle</button>
<button class="tab" data-tab="t-method" onclick="showTab('t-method',this)">Methodology</button>
</div>
<div id="t-findings" class="tabc active">
<div class="note"><b>Remediation guidance:</b> P0 = actively exploited
(CISA KEV) and confirmed present &mdash; remediate immediately (check the KEV
due date). P1 = high severity or verified/confirmed presence &mdash; patch
this cycle. P2 = lower confidence or moderate severity &mdash; schedule.
P3 = monitor. Package-based findings can be affected by vendor backported
fixes &mdash; cross-check the distro advisory before trusting severity.
Each row has a "How to fix" dropdown with concrete steps.</div>
<input id="flt" placeholder="filter: cve / product / host..." onkeyup="applyFilter()">
<table><thead><tr><th>Pri</th><th>CVE</th><th>Host / product</th>
<th>Version seen</th><th>Severity</th><th>Status</th><th>Observation</th>
<th>Fix &amp; evidence</th></tr></thead><tbody>%s</tbody></table>
<h2>Top findings in detail</h2>%s
</div>
<div id="t-mitigation" class="tabc">
<div class="note"><b>Mitigation plan</b> groups findings by the concrete
action that resolves them (package upgrade, KEV required action, manual
review) and ranks groups by weighted severity they would resolve
(CVSS &times; confidence, KEV bonus). Work top to bottom.</div>
<table><thead><tr><th>Rank</th><th>Action</th><th>Resolves</th>
<th>P0 / P1</th><th>Max CVSS</th><th>Weight</th><th>Example CVEs</th>
<th>Hosts</th></tr></thead><tbody>%s</tbody></table>
</div>
<div id="t-plugins" class="tabc">
<h2>Observation plugins (%d)</h2>
<div class="note">A plugin is a <b>read-only local observation</b> recorded in the
centralized data file. It can only state what it actually read: a version a program
reports about itself, a cached distro status, a kernel config option, a file listing a
CVE. Where an observation cannot decide a claim, the finding stays <b>unverified</b> and
the manual verification step is recorded instead &mdash; a plugin never turns a version
match into a verdict it cannot support.</div>
<table><thead><tr><th>Plugin</th><th>Product</th><th>What it proves</th>
<th>What it read here</th><th>Verdicts this run</th><th>Authority</th>
<th>Manual verification for medium and above</th></tr></thead><tbody>%s</tbody></table>
<h2>Manual verification record</h2>%s
</div>
<div id="t-services" class="tabc">
<h2>Services detected (%d)</h2>
<table><thead><tr><th>Port</th><th>Service</th><th>Fingerprint</th></tr>
</thead><tbody>%s</tbody></table>
</div>
<div id="t-eol" class="tabc">
<h2>EOL / lifecycle risks (%d)</h2>
<table><thead><tr><th>Product</th><th>Version</th><th>Rule</th><th>Guidance
</th></tr></thead><tbody>%s</tbody></table>
</div>
<div id="t-method" class="tabc">
<h2>Methodology &amp; limitations</h2>
<div class="note">This tool is a <b>defensive, read-only</b> scanner. Checks
combine (1) local or SSH-based package/kernel inventory, (2) unauthenticated
read-only network probes (banner grabs, HTTP headers, benign protocol
handshakes), and (3) CVE data from the local cache (built from the NVD API
plus CISA KEV). No exploit payloads are delivered; nothing on the target is
modified. The CVE cache is a separate file the script only reads; refresh it
with --update (full) or --update-inc (differential).</div>
<div class="note"><b>Matching rules:</b> a product entry must match by
normalized product name AND vendor gating (distro-packager CPEs only apply
to hosts running that distro) AND the installed version must fall inside
version-bounded advisory ranges. Wildcard/unbounded CPE entries are ignored
whenever the advisory pins any version, and produce POTENTIAL-only findings
otherwise &mdash; this removes the version-only false positives.</div>
<div class="note"><b>Release guard:</b> the distro status cache holds fix rows for
one release. A fix version published for that release is not authority for a host
running a different release, so a host that reports its own codename is judged
against its own codename, and the difference is recorded in the finding. A host
that reports no codename is judged against the cached release, and the report says
so as an assumption.</div>
<div class="note"><b>Limitations:</b> package-based matches may miss vendor
backported fixes (verify with your distro advisory). OS-CPE matches are
labeled POTENTIAL and filtered to CVSS &ge; 7 or KEV. Network-only detection
cannot see patched-but-not-updated services. Encrypted/auth-protected
services may not reveal versions &mdash; use --ssh-user for an authenticated
scan.</div>
<div class="small">Data: NVD API 2.0 &amp; CISA KEV catalog (cached);
bundled EOL seed rules. Report generated by vscan2026 v%s.</div>
</div>
</div><script>%s</script></body></html>""" % (
        esc(meta.get("target", "local")), CSS, esc(meta.get("target", "local")),
        esc(gen), esc(APP_VER), fs.get("cves", 0), fs.get("kev", 0),
        esc(cache_line),
        len(findings), counts["P0"], counts["P1"], counts["P2"], counts["P3"],
        len(eols), "".join(rows), "".join(detail_blocks),
        "".join(plan_rows),
        (meta.get("plugin_stats") or {}).get("catalog", 0),
        plugin_table_rows(meta.get("plugin_stats") or {}),
        manual_verification_html(meta.get("manual_verification") or {}),
        len(services), svc_rows,
        len(eols), eol_rows, esc(APP_VER), JS)
# ============================================================ TUI ===========
def _ask(prompt, default=None, secret=False):
    try:
        import getpass
        if secret:
            val = getpass.getpass(prompt) or ""
        else:
            val = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        die("\nAborted by user.")
        return ""
    return val or (default if default is not None else "")

def tui(args):
    section("vscan2026 walkthrough")
    print("This scanner is READ-ONLY: no payloads, no state changes.")
    print("CVE data is read from the local cache; refresh it separately "
          "with --update or --update-inc.\n")
    if args.target:
        print("Target preset on CLI: %s" % args.target)
        if _ask("Also scan this host? [y/N]: ", "n").lower().startswith("y"):
            args.local = True
    else:
        print("1) What should be scanned?")
        print("   [1] This host (local inventory)")
        print("   [2] A remote host (network probes)")
        print("   [3] Both (recommended)")
        choice = _ask("Choice [3]: ", "3")
        if choice == "2":
            args.target = _ask("Remote IP/hostname: ", "").strip()
            if not args.target:
                die("A remote target is required.")
        elif choice == "1":
            args.local = True
        else:
            args.local = True
            r = _ask("Remote IP/hostname (blank to skip): ", "").strip()
            args.target = r or None
    if args.target and not args.ssh_user:
        print("\n2) SSH authenticated scan (much more accurate)?")
        print("   [1] No  [2] Yes, with key  [3] Yes, with password")
        a = _ask("Choice [1]: ", "1")
        if a == "3":
            if not have_cmd("sshpass"):
                warn("sshpass not found - password auth disabled; "
                     "installing is recommended (apt install sshpass)")
            args.ssh_user = _ask("SSH user: ", "root")
            args.ssh_pass = _ask("Password: ", "", secret=True)
            args.cred_source = "typed at the prompt, not in the process list"
        elif a == "2":
            args.ssh_user = _ask("SSH user: ", "root")
            args.ssh_key = _ask("Key path (~/.ssh/id_ed25519): ",
                                os.path.expanduser("~/.ssh/id_ed25519"))
        if a in ("2", "3"):
            p = _ask("SSH port [22]: ", "22")
            try:
                args.ssh_port = int(p)
            except ValueError:
                args.ssh_port = 22
    elif args.target and args.ssh_user:
        print("SSH preset on CLI: user=%s" % args.ssh_user)
    if args.min_cvss != 0.0:
        print("\nMin CVSS preset on CLI: %.1f" % args.min_cvss)
    else:
        print("\n4) Minimum CVSS for the report [0 = everything, "
              "7 = high+]: ")
        m = _ask("Choice [0]: ", "0")
        try:
            args.min_cvss = float(m)
        except ValueError:
            args.min_cvss = 0.0
    if args.report:
        print("\nReport preset on CLI: %s" % args.report)
    else:
        print("\n5) Report file (HTML):")
        args.report = _ask("Path [%s]: " % _default_report(),
                           _default_report())
    if args.json_out:
        print("JSON report preset on CLI: %s" % args.json_out)
    else:
        print("\n6) Also write a JSON report? Path (blank = no): ")
        j = _ask("Path: ", "").strip()
        if j:
            args.json_out = j
    print("\nStarting scan with:")
    print("   local=%s remote=%s ssh=%s offline=%s min_cvss=%s" %
          (getattr(args, "local", False), args.target,
           bool(args.ssh_user), args.offline, args.min_cvss))
    _ask("Press Enter to begin...")
    return args

def _default_report():
    host = "local"
    return os.path.join(
        OUT_DIR, "vscan2026-report-%s-%s.html" % (
            host, _dt.datetime.now().strftime("%Y%m%d-%H%M")))
# ============================================================ CLI / main ====
def parse_args():
    ap = argparse.ArgumentParser(
        prog="vscan2026.sh",
        description="Defensive CVE vulnerability scanner (read-only, "
                    "blue/purple team). Scans this host and/or a remote IP; "
                    "writes an HTML report of what needs remediation. CVE "
                    "data lives in a separate cache file; refresh it with "
                    "--update or --update-inc.",
        epilog="Safe mode is always on: probes are banner grabs, HTTP "
               "headers and benign protocol handshakes only. No exploit "
               "payloads are delivered and nothing is modified.")
    ap.add_argument("target", nargs="?", help="remote IP/hostname to scan "
                    "(omit to scan the local host)")
    ap.add_argument("--tui", action="store_true",
                    help="interactive walkthrough setup")
    ap.add_argument("--local", action="store_true",
                    help="scan this host too even when a target is given")
    ap.add_argument("--ssh-user", default=None, help="SSH user for "
                    "authenticated remote scan")
    ap.add_argument("--ssh-pass", default=None, help="SSH password "
                    "(needs sshpass; prefer --ssh-key). VSCAN_SSH_PASS is read "
                    "when this is not given, which keeps the password out of "
                    "the process list; the report names which route was used")
    ap.add_argument("--ssh-key", default=None, help="path to SSH private key")
    ap.add_argument("--ssh-port", default=22, type=int)
    ap.add_argument("--ports", default=None, help="comma list or ranges, "
                    "e.g. 22,80,443 or 20-25,3306")
    ap.add_argument("--connect-timeout", default=3.0, type=float)
    ap.add_argument("--min-cvss", default=0.0, type=float,
                    help="ignore 2026 CVEs below this CVSS (OS-CPE matches "
                    "always use >=7)")
    ap.add_argument("--update", action="store_true",
                    help="full (re)fetch of the CVE cache, then exit "
                         "(all years unless --since)")
    ap.add_argument("--update-inc", "--update-incremental",
                    action="store_true", dest="update_inc",
                    help="differential CVE cache update: fetch only CVEs "
                         "published/modified since the last cache pull")
    ap.add_argument("--since", default=None, metavar="YEAR",
                    help="with --update: fetch only CVEs published since "
                         "Jan 1 of YEAR (default: all years)")
    ap.add_argument("--update-cve-data", action="store_true",
                    help="record what the plugins observed into the centralized data "
                         "file (detections.json) and add an unverified plugin entry for "
                         "each product that produced speculative findings but had no "
                         "plugin. Writes only to the tool's own data directory.")
    ap.add_argument("--no-plugins", action="store_true",
                    help="do not run the plugin observations; findings are reported as "
                         "the version data alone can support them")
    ap.add_argument("--dry-run", action="store_true",
                    help="write nothing: the report paths and the data-file changes are "
                         "reported as what would happen, and no file is created or changed")
    ap.add_argument("--cache-info", action="store_true",
                    help="show CVE cache age/coverage and exit")
    ap.add_argument("--offline", action="store_true",
                    help="deprecated (the scanner reads the cache by "
                         "default and never auto-updates)")
    ap.add_argument("--report", default=None, help="HTML report path")
    ap.add_argument("--json-out", default=None, help="optional JSON report")
    ap.add_argument("--quick", action="store_true",
                    help="faster, lighter scan")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("-v", "--verbose", action="count", default=0)
    ap.add_argument("--version", action="version",
                    version="vscan2026 v%s" % APP_VER)
    return ap.parse_args()

def parse_ports(spec):
    if not spec:
        return DEFAULT_PORTS
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                out.extend(range(int(a), int(b) + 1))
            except ValueError:
                warn("bad port range: %s" % part)
        else:
            try:
                out.append(int(part))
            except ValueError:
                warn("bad port: %s" % part)
    return sorted(set(p for p in out if 1 <= p <= 65535))

def is_local_target(host):
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        if host.lower() == socket.gethostname().lower():
            return True
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(host)
        local_ips = set(["127.0.0.1"])
        try:
            local_ips.add(socket.gethostbyname(socket.gethostname()))
        except Exception:
            pass
        return ip in local_ips
    except Exception:
        return False

def collect_services(records, probe_results, host_label):
    """Turn probe results into inventory items + service summary."""
    items, services = [], []
    for r in probe_results:
        services.append(r)
        for (prod, ver, ev) in r.get("products", []):
            if not prod:
                continue
            items.append({"name": prod, "version": ver or "",
                          "src": "probe-banner",
                          "evidence": "port %d %s: %s" % (
                              r.get("port", 0), r.get("service", ""), ev)})
    return items, services

def main():
    global COLOR, QUIET, VERBOSE, OUT_DIR
    args = parse_args()
    COLOR = COLOR and not args.no_color and sys.stdout.isatty()
    QUIET = args.quiet
    VERBOSE = args.verbose
    OUT_DIR = (os.path.dirname(os.path.abspath(args.report))
               if args.report else os.getcwd())
    args.cred_source = ""
    if args.ssh_pass:
        args.cred_source = ("command line (--ssh-pass), visible in the process "
                            "list")
    elif os.environ.get("VSCAN_SSH_PASS"):
        args.ssh_pass = os.environ.get("VSCAN_SSH_PASS")
        args.cred_source = ("environment variable VSCAN_SSH_PASS, not visible in "
                            "the process list")
    if args.ssh_user and args.cred_source and not QUIET:
        warn("SSH credential source: %s" % args.cred_source)
    if args.cache_info:
        meta, records = load_cve_cache()
        print("CVE cache file : %s" % CVE_CACHE)
        print(cache_freshness_line(meta))
        if meta:
            print("Cache mode     : %s" % meta.get("mode", "?"))
            print("Records        : %d" % len(records))
        kev = load_kev_cache()
        if kev:
            print("KEV cache      : %d entries, pulled %.1f d ago (%s)" % (
                len(kev.get("vulnerabilities", []) or []),
                cache_age(KEV_CACHE) / 86400.0, KEV_CACHE))
            print("Refresh with   : --update (full) or --update-inc "
                  "(differential)")
        print(distro_cache_line(load_distro_cache()))
        det = load_detections()
        print("Detection checks: %s (%d CVEs with extra checks)" % (
            DETECTIONS_FILE, len((det or {}).get("checks") or {})))
        tr = load_tracker_cache()
        if tr:
            print("Tracker cache     : %d CVEs verified against the Ubuntu "
                  "tracker (%s)" % (len(tr), TRACKER_CACHE))
        sys.exit(0)
    if args.tui:
        args = tui(args)
    if args.update:
        fetch_cve_full(since_year=args.since)
        fetch_kev(force=True)
        sys.exit(0)
    if args.update_inc:
        fetch_cve_incremental()
        fetch_kev(force=True)
        try:
            fetch_usn_data(local_codename())
        except SystemExit:
            raise
        except Exception as e:
            warn("USN fetch failed: %s" % e)
        sys.exit(0)
    target = (args.target or "").strip()
    do_local = args.local or not target or is_local_target(target)
    section("vscan2026 v%s — defensive CVE scan (read-only)" % APP_VER)
    if not QUIET:
        print("  Mode: read-only. No payloads, no changes, no exploitation "
              "beyond verification.\n")
    # ---- CVE cache: read-only by default, never auto-fetched ----
    records, kev_json = {}, None
    cache_meta = None
    if args.offline:
        warn("--offline is deprecated: the scanner reads the cache by "
             "default and never auto-updates.")
    cache_meta, records = load_cve_cache()
    if cache_meta is None:
        warn("No CVE cache found at %s" % CVE_CACHE)
        warn("Run: ./vscan2026.sh --update   (full fetch; add --since YEAR "
             "to limit years)")
        warn("Proceeding with bundled EOL/lifecycle rules only.")
        cache_line = cache_freshness_line(None)
    else:
        line = cache_freshness_line(cache_meta)
        info(line)
        if "STALE" in line:
            warn("CVE cache is stale - run ./vscan2026.sh --update-inc "
                 "(fast differential) or --update (full refetch).")
        cache_line = line
    kev_json = load_kev_cache()
    if kev_json:
        records = apply_kev(records, kev_json)
    feed_stats = {"cves": len(records), "kev": 0}
    if kev_json:
        feed_stats["kev"] = len(kev_json.get("vulnerabilities", []) or [])
    else:
        feed_stats["kev"] = len([r for r in records.values()
                                 if r.get("kev")])
    # ---- inventory + probes ----
    all_findings, all_eols = [], []
    services, inventories = [], []
    host_label = target or (platform.node() or "localhost")
    if do_local:
        info("Collecting local inventory...")
        inv = scan_local_inventory(quick=args.quick)
        inventories.append(("local", inv))
    if target:
        info("Probing remote host %s (read-only)..." % target)
        probe_results = network_scan(target, parse_ports(args.ports),
                                     args.connect_timeout, quick=args.quick)
        svc_items, services = collect_services(records, probe_results,
                                               target)
        inventories.append((target, svc_items))
        if args.ssh_user:
            info("Running SSH authenticated scan on %s..." % target)
            ssh_items = ssh_scan(args.ssh_user, target, args.ssh_port,
                                 args.ssh_pass, args.ssh_key,
                                 quick=args.quick)
            if ssh_items:
                inventories.append((target, ssh_items))
        if not probe_results:
            warn("No responsive ports on %s; consider --ssh-user for an "
                 "authenticated scan." % target)
    # ---- matching ----
    for (hlabel, inv) in inventories:
        fnd = match_findings(records, inv, kev_json, hlabel)
        all_findings.extend(fnd)
        all_eols.extend(eol_findings(inv, hlabel))
    all_findings = [f for f in all_findings
                    if f["score"] >= args.min_cvss or f["kev"]]
    # dedupe across inventories (same host scanned twice)
    uniq = {}
    for f in all_findings:
        k = (f["cve"], f["product"], f["host"])
        g = uniq.get(k)
        if g is None or CONF_RANK[f["confidence"]] < CONF_RANK[
                g["confidence"]]:
            if g and f["evidence"] and g["evidence"]:
                f["evidence"] = list(dict.fromkeys(
                    g["evidence"] + f["evidence"]))[:4]
            uniq[k] = f
    all_findings = sorted(uniq.values(), key=finding_sort_key)
    # ---- distro-accurate verification + detection checks ----
    inv_map = dict(inventories)
    dline = distro_cache_line(load_distro_cache())
    info(dline)
    all_findings, _applied = resolve_distro_status(all_findings, inv_map)
    all_findings = apply_detection_checks(all_findings, inv_map)
    try:
        all_findings, tstat = verify_with_tracker(all_findings, inv_map)
    except Exception as e:
        warn("Tracker verification skipped: %s" % e)
        tstat = None
    try:
        all_findings, tcache_drop, tcache_settled = \
            resolve_cached_tracker_verdicts(all_findings, inv_map)
    except Exception as e:
        warn("Cached tracker verdicts skipped: %s" % e)
        tcache_drop, tcache_settled = 0, 0
    plugin_stats = None
    try:
        if not args.no_plugins:
            all_findings, plugin_stats = apply_plugins(
                all_findings, inv_map, local_host=host_label)
    except Exception as e:
        warn("Plugin observations skipped: %s" % e)
    if getattr(args, "update_cve_data", False) and plugin_stats:
        det = load_detections()
        if not det:
            warn("--update-cve-data refused: %s could not be read" % DETECTIONS_FILE)
        else:
            try:
                updated, added = update_cve_data(plugin_stats, det)
                if args.dry_run:
                    info("Dry run: %d plugin observations and %d new plugin entries "
                         "would be recorded in %s; nothing was written"
                         % (updated, added, DETECTIONS_FILE))
                else:
                    tmp = DETECTIONS_FILE + ".new"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(det, fh, indent=2)
                    os.replace(tmp, DETECTIONS_FILE)
                    ok("CVE data updated: %d plugin observations recorded, %d new "
                       "unverified plugin entries added in %s"
                       % (updated, added, DETECTIONS_FILE))
            except Exception as e:
                die("Could not update %s: %s" % (DETECTIONS_FILE, e))
    all_eols = list({(e["product"], e["version"], e["host"], e["label"]): e
                     for e in all_eols}.values())
    # ---- report ----
    meta = {"target": host_label, "feed_stats": feed_stats,
            "cache_line": cache_line,
            "credential_source": getattr(args, "cred_source", ""),
            "distro_line": dline if do_local else None,
            "membership_line": membership_line(all_findings, tcache_drop),
            "plugin_line": plugin_line(
                plugin_stats,
                scope=("this machine" if not target else
                       "this machine; findings about %s cannot be observed from here"
                       % host_label)),
            "plugin_stats": plugin_stats or {},
            "manual_verification": (load_detections() or {}).get(
                "manual_verification") or {}}
    rep_path = args.report or _default_report()
    if args.dry_run:
        info("Dry run: nothing written. Report would go to %s%s"
             % (os.path.abspath(rep_path),
                " and JSON to %s" % os.path.abspath(args.json_out)
                if args.json_out else ""))
    else:
        try:
            with open(rep_path, "w", encoding="utf-8") as fh:
                fh.write(build_html_report(all_findings, all_eols, services,
                                           meta))
            ok("HTML report written: %s" % os.path.abspath(rep_path))
        except Exception as e:
            die("Could not write report: %s" % e)
    if args.json_out and not args.dry_run:
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(json_report(all_findings, all_eols, services,
                                      meta), fh, indent=2, default=str)
            ok("JSON report written: %s" % os.path.abspath(args.json_out))
        except Exception as e:
            warn("JSON report failed: %s" % e)
    # ---- console summary ----
    if not QUIET:
        counts = count_by_bucket(all_findings)
        print("")
        info("Findings: %d total | P0(KEV) %d | P1 %d | P2 %d | P3 %d | "
             "EOL risks %d" % (len(all_findings), counts["P0"], counts["P1"],
                               counts["P2"], counts["P3"], len(all_eols)))
        mline = meta.get("membership_line")
        if mline:
            info(mline)
        pline = meta.get("plugin_line")
        if pline:
            info(pline)
        for f in all_findings[:12]:
            print("  %-9s %-24s %-18s %s%-4.1f %-8s %s" % (
                priority_bucket(f), f["cve"], f["product"][:18],
                f["version"][:10] + " " if f["version"] else "", f["score"],
                f["severity"], f["confidence"]))
        if len(all_findings) > 12:
            print("  ... %d more in the report" % (len(all_findings) - 12))
        if args.dry_run:
            print("")
            ok("Dry run: no report written. The report would have gone to %s"
               % os.path.abspath(rep_path))
        else:
            print("")
            ok("Remediation report: %s" % os.path.abspath(rep_path))
    sys.exit(1 if any(priority_bucket(f) in ("P0", "P1")
                      for f in all_findings) else 0)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        err("Interrupted.")
        sys.exit(130)
VSCAN_PY_BUNDLE_2026
trap 'rm -f "$VSCAN_TMP"' EXIT INT TERM
PYTHONDONTWRITEBYTECODE=1 python3 "$VSCAN_TMP" "$@"







