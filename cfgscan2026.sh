#!/usr/bin/env bash
# =============================================================================
# cfgscan2026.sh — single-file configuration & best-practices security scanner
#
# Script 2 of 3 in the SISploits defensive family (see DeveloperNotes.txt):
#   1. vscan2026.sh   — CVE vulnerability scanner
#   2. cfgscan2026.sh — THIS: non-CVE configuration / default-credential checks
#   3. netmap         — (future) network discovery & mapper
#
# Behavior : READ-ONLY config inspection + benign, read-only protocol probes.
#            The ONLY state-touching module is credential checking (real login
#            attempts) and it is HARD-GATED: it requires --credential-check
#            AND typed approval (or --auto-approve) with a full, explicit
#            danger disclosure. Without approval it never runs.
#
# Usage:
#   ./cfgscan2026.sh                          # scan the local host (default)
#   ./cfgscan2026.sh --json-out o.json --report r.html
#   ./cfgscan2026.sh --hosts targets.txt      # remote scan (one IP per line)
#   ./cfgscan2026.sh --hosts t.txt --ports 22,80,443,8000-8100
#   ./cfgscan2026.sh --credential-check       # opt in to default-cred checks
#   ./cfgscan2026.sh --list-aggressive        # show the aggressive-mode catalog
#   ./cfgscan2026.sh --aggressive             # opt in to impactful-but-read-only
#   ./cfgscan2026.sh --aggressive-only smtp-relay,dns-axfr
#     Aggressive mode covers checks that can affect operations (IDS/WAF alerts,
#     mail logs, app exception paths, provider blocklists). It is opt-in and the
#     catalog is printed every time it is used. Login attempts remain behind the
#     separate --credential-check gate.
#
# Remote targets file format (one target per line, '#' = comment):
#   10.0.0.5            (scan default probe ports)
#   10.0.0.5:22         (scan only port 22)
#   10.0.0.5,22,80,443  (scan only listed ports)
#
# Requirements: python3 (stdlib only). Optional: openssl (cert details),
#               sshpass (SSH credential checks), mongosh/mongo (mongo auth
#               state). Root/sudo gives full coverage of file/SSH checks.
# Exit codes  : 0 = no HIGH/CRITICAL findings, 1 = HIGH/CRITICAL present,
#               2 = error.
# =============================================================================
set -uo pipefail

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required but was not found in PATH." >&2
  exit 2
fi

CFG_TMP=$(mktemp "${TMPDIR:-/tmp}/cfgscan2026.XXXXXX.py") || exit 2
trap 'rm -f "$CFG_TMP"' EXIT INT TERM

cat > "$CFG_TMP" <<'CFGSCAN_PY_BUNDLE_2026'
# cfgscan2026 core (extractable for tests; same pattern as vscan2026)
APP_VER = "2.0.0"

import argparse
import base64 as _b64
import ftplib as _ftp
import hashlib as _hash
import html as _hp2
import html.parser as _hp
import http.client as _httpc
import json
import glob as _glob
import os
import re as _re
import shutil as _shutil
import socket
import ssl
import struct
import subprocess as _sub
import sys
import time as _time
import urllib.parse as _up

FINDINGS = []
CHANNELS = []            # auth surfaces for the (gated) credential module
CRED = {"requested": False, "approved": False, "declined": False,
        "attempts": 0, "successes": 0, "channels": 0,
        "skipped": [], "successes_list": []}
ARGS = None
AGG = {"enabled": False, "only": [], "ran": []}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ---------------------------------------------------------------------------
# AGGRESSIVE MODE — checks that are still non-destructive, but can plausibly
# affect operations (extra traffic, provider blocklists, IDS/WAF alerts,
# log flooding, app exception paths). They NEVER run unless --aggressive is
# selected. Each has an id so a subset can be chosen with --aggressive-only.
# ---------------------------------------------------------------------------
AGG_CATALOG = [
    ("dns-axfr", "DNS zone transfer attempt (AXFR)",
     "Heavy, distinctive query; logged as reconnaissance by most DNS "
     "monitors and can be rate-limited."),
    ("dns-recursion", "Open-resolver recursion test",
     "Large response from an external name; can trip rate limits/RRL and "
     "monitoring."),
    ("exposure-deep", "Extended exposure sweep (framework + admin paths)",
     "Higher request volume per HTTP port; may hit app metrics/WAF."),
    ("http-methods", "HTTP method probes (OPTIONS/TRACE)",
     "Non-GET requests; TRACE is a scanner signature and some WAFs block "
     "the probe outright."),
    ("http-cors", "CORS preflight/origin reflection test",
     "Sends Origin + credentials preflight; can alert WAF and poison "
     "application logs."),
    ("http-error-verbosity", "Deliberate error trigger (verbose-error test)",
     "Forces an application exception; may log errors, trigger alerts or "
     "consume app resources."),
    ("http-host-header", "Host-header reflection test",
     "Injects an unusual Host header; can poison caches or trigger alerts."),
    ("http-proxy-trust", "X-Forwarded-For / proxy trust test",
     "Injects proxy headers; may alter WAF/logging decisions in the app."),
    ("tls-cipher-scan", "Enumerate accepted TLS ciphers/groups",
     "Many handshakes in a row; commonly triggers IDS and rate limits."),
    ("smb-null", "SMB guest/null-session enumeration",
     "Anonymous session setup; can flag accounts, alert EDR/IDS, and on "
     "old servers be disruptive."),
    ("ldap-anon-search", "LDAP anonymous search (beyond rootDSE)",
     "Reads directory entries; may expose data and trip monitoring."),
    ("smtp-relay", "SMTP open-relay probe",
     "Sends MAIL FROM/RCPT TO: creates mail logs, can add the scanning "
     "host to blocklists, and may be policy-violating."),
    ("ftp-anon", "Anonymous FTP login attempt",
     "A real login (user 'anonymous'); routed through the gated credential "
     "module so it still needs approval."),
    ("ntp-monitor", "NTP monitoring query (monlist/readvar)",
     "Historic amplification check; triggers IDS signatures."),
    ("rpcinfo", "rpcbind program listing",
     "RPC LISTCALL/DUMP queries; reconnaissance signature."),
    ("nfs-exports", "NFS export listing (showmount)",
     "Read-only RPC query, but flagged as reconnaissance."),
    ("x11-probe", "X11 display connection probe",
     "Opens an X connection; can log entries and pop auth prompts."),
    ("mqtt-anon", "MQTT anonymous CONNECT",
     "A login attempt at the broker (anonymous); counted against the "
     "credential budgets when the module is approved."),
    ("rsync-list", "rsync module listing",
     "Requests the module list; logged by rsync daemons and flagged as "
     "reconnaissance."),
    ("mssql-ssrp", "MS SQL SSRP resolver query (UDP 1434)",
     "Instance-enumeration packet; a common IDS signature and can be "
     "rate-limited."),
]
AGG_IDS = [c[0] for c in AGG_CATALOG]
AGG_NAMES = {c[0]: c[1] for c in AGG_CATALOG}
AGG_IMPACT = {c[0]: c[2] for c in AGG_CATALOG}


def agg_ok(check_id):
    """True only when aggressive mode is selected and this check is in scope.
    Passing the gate is recorded, so the report shows what actually ran."""
    if not ARGS or not getattr(ARGS, "aggressive", False):
        return False
    only = getattr(ARGS, "aggressive_only", None)
    if only and check_id not in only:
        return False
    agg_run(check_id)
    return True


def agg_run(check_id):
    """Audit trail: record which aggressive checks actually executed."""
    entry = {"id": check_id, "name": AGG_NAMES.get(check_id, check_id)}
    if entry not in AGG["ran"]:
        AGG["ran"].append(entry)


def _stat(path):
    """(mode-with-special-bits, uid, gid) or (None, None, None)."""
    try:
        st = os.stat(path)
        return st.st_mode & 0o7777, st.st_uid, st.st_gid
    except Exception:
        return None, None, None


def _gname(uid):
    try:
        import pwd as _pwd
        return _pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def info(msg):
    print("[*] " + msg, file=sys.stderr)


def warn(msg):
    print("[!] " + msg, file=sys.stderr)


def _txt(x):
    if isinstance(x, bytes):
        return x.decode("utf-8", "replace")
    return str(x) if x is not None else ""


def add_finding(sev, cat, title, detail, evidence=None, fix="",
                host="local", agg=False):
    entry = {"sev": sev, "cat": _txt(cat), "title": _txt(title),
             "detail": _txt(detail),
             "evidence": [_txt(e) for e in (evidence or [])],
             "fix": _txt(fix), "host": _txt(host),
             "agg": bool(agg), "agg_id": _txt(agg) if agg else ""}
    for f in FINDINGS:  # dedupe identical findings across ports/hosts
        if (f["sev"], f["cat"], f["title"], f["detail"]) == \
                (entry["sev"], entry["cat"], entry["title"],
                 entry["detail"]):
            return
    if agg:
        agg_run(entry["agg_id"])
    FINDINGS.append(entry)


def run(cmd, timeout=30):
    """Run a read-only shell command; returns (rc, stdout)."""
    try:
        p = _sub.run(cmd, shell=True, capture_output=True, text=True,
                     timeout=timeout)
        return p.returncode, (p.stdout or "").strip()
    except Exception:
        return 1, ""


def which(binname):
    return _shutil.which(binname)


def parse_hosts_file(path):
    hosts = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                hosts.append(line)
    except Exception as e:
        warn("cannot read hosts file %s: %s" % (path, e))
        raise SystemExit(2)
    if not hosts:
        warn("hosts file %s contains no targets" % path)
        raise SystemExit(2)
    return hosts


def parse_ports(spec):
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            try:
                ports.extend(range(int(lo), int(hi) + 1))
            except ValueError:
                warn("bad port spec: %r" % part)
                raise SystemExit(2)
        else:
            try:
                ports.append(int(part))
            except ValueError:
                warn("bad port spec: %r" % part)
                raise SystemExit(2)
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        warn("ports out of range: %r" % bad)
        raise SystemExit(2)
    return sorted(set(ports))


def tcp_connect(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    try:
        s = socket.create_connection((host, port), timeout=t)
        return s
    except Exception:
        return None


def recv_n(s, n, timeout=2.0):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        try:
            chunk = s.recv(min(4096, n - len(buf)))
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def recv_line(s, timeout=2.0):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < 4096:
        try:
            c = s.recv(1)
        except Exception:
            break
        if not c:
            break
        buf += c
        if b"\n" in buf:
            break
    return buf


def send_line(s, text):
    s.sendall((text + "\r\n").encode())


def grab_banner(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.settimeout(1.5)
        try:
            data = s.recv(512)
        except Exception:
            data = b""
        # Some plaintext services wait for input first; a bare CRLF is a
        # harmless read trigger on ftp/smtp/pop/imap/redis-style services.
        if not data:
            try:
                s.sendall(b"\r\n")
                data = s.recv(512)
            except Exception:
                data = b""
        return data[:512]
    finally:
        try:
            s.close()
        except Exception:
            pass
def http_req(host, port, path="/", method="GET", headers=None, tls=False,
             timeout=None):
    """Returns (status, headers-dict-lower, body-bytes) or None."""
    t = timeout or (ARGS.timeout if ARGS else 5.0)
    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = _httpc.HTTPSConnection(host, port, timeout=t, context=ctx)
        else:
            conn = _httpc.HTTPConnection(host, port, timeout=t)
        conn.request(method, path, headers=headers or {})
        r = conn.getresponse()
        body = r.read(262144)
        hdr = {}
        for k, v in r.getheaders():
            hdr[k.lower()] = v
        conn.close()
        return r.status, hdr, body
    except Exception:
        return None


def tls_handshake(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 5.0)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = socket.create_connection((host, port), timeout=t)
        ss = ctx.wrap_socket(s, server_hostname=host)
        ver = ss.version()
        der = ss.getpeercert(binary_form=True)
        ss.close()
        return ver, der
    except Exception as e:
        return None, str(e)


def tls_legacy_versions(host, port):
    """Test whether TLSv1.0 / TLSv1.1 handshakes are accepted."""
    accepted = []
    tests = [("TLSv1.0", ssl.TLSVersion.TLSv1),
             ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]
    for name, ver in tests:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            s = socket.create_connection((host, port),
                                         timeout=ARGS.timeout)
            ss = ctx.wrap_socket(s, server_hostname=host)
            accepted.append(name)
            ss.close()
        except Exception:
            pass
    return accepted


def openssl_cert_info(host, port):
    """Cert details via the openssl binary (subject/issuer/dates/keysize)."""
    if not which("openssl"):
        return {}
    try:
        p = _sub.run(["openssl", "s_client", "-connect", "%s:%s" % (host,
                     port), "-servername", host],
                     input=b"", capture_output=True, timeout=15)
        out = (p.stdout or b"").decode("utf-8", "replace") + \
              (p.stderr or b"").decode("utf-8", "replace")
        m = _re.search(r"-----BEGIN CERTIFICATE-----.*?"
                       r"-----END CERTIFICATE-----", out, _re.S)
        if not m:
            return {}
        pem = m.group(0) + "\n"
        tmp = "/tmp/cfgscan_cert_%d.pem" % os.getpid()
        with open(tmp, "w") as fh:
            fh.write(pem)
        rc, so = run("openssl x509 -noout -subject -issuer -enddate -serial "
                     " -in %s 2>/dev/null" % tmp, 15)
        rc2, st = run("openssl x509 -noout -text -in %s 2>/dev/null | "
                      "grep -i 'Public-Key'" % tmp, 15)
        os.unlink(tmp)
        d = {}
        for line in (so or "").splitlines():
            if line.startswith("subject"):
                d["subject"] = line.split("=", 1)[-1].strip()
            elif line.startswith("issuer"):
                d["issuer"] = line.split("=", 1)[-1].strip()
            elif line.startswith("notAfter"):
                d["notAfter"] = line.split("=", 1)[-1].strip()
        if st:
            m2 = _re.search(r"Public-Key:\s*\((\d+) bit", st)
            if m2:
                d["keybits"] = int(m2.group(1))
        return d
    except Exception:
        return {}


FP_VENDORS = [
    (_re.compile(r"grafana", _re.I), "grafana"),
    (_re.compile(r"rabbitmq", _re.I), "rabbitmq"),
    (_re.compile(r"tomcat|apache tomcat", _re.I), "tomcat"),
    (_re.compile(r"jenkins", _re.I), "jenkins"),
    (_re.compile(r"sonarqube", _re.I), "sonarqube"),
    (_re.compile(r"splunk", _re.I), "splunk"),
    (_re.compile(r"zabbix", _re.I), "zabbix"),
    (_re.compile(r"pi-?hole", _re.I), "pihole"),
    (_re.compile(r"nexus ?repository|sonatype", _re.I), "nexus"),
    (_re.compile(r"synology", _re.I), "synology"),
    (_re.compile(r"qnap", _re.I), "qnap"),
    (_re.compile(r"pfsense", _re.I), "pfsense"),
    (_re.compile(r"opnsense", _re.I), "opnsense"),
    (_re.compile(r"ubnt|ubiquiti|unifi", _re.I), "ubiquiti"),
    (_re.compile(r"cisco", _re.I), "cisco"),
    (_re.compile(r"juniper|netscreen", _re.I), "juniper"),
    (_re.compile(r"forti(?:net|gate)", _re.I), "fortinet"),
    (_re.compile(r"palo ?alto", _re.I), "paloalto"),
    (_re.compile(r"sonicwall", _re.I), "sonicwall"),
    (_re.compile(r"hikvision", _re.I), "hikvision"),
    (_re.compile(r"dahua", _re.I), "dahua"),
    (_re.compile(r"axis", _re.I), "axis"),
    (_re.compile(r"idrac|dell ?remote", _re.I), "idrac"),
    (_re.compile(r"integrated lights-?out|ilo|hpe ?management", _re.I),
     "ilo"),
    (_re.compile(r"supermicro", _re.I), "supermicro"),
    (_re.compile(r"esxi|vmware", _re.I), "esxi"),
    (_re.compile(r"xerox", _re.I), "xerox"),
    (_re.compile(r"ricoh", _re.I), "ricoh"),
    (_re.compile(r"canon", _re.I), "canon"),
    (_re.compile(r"brother", _re.I), "brother"),
    (_re.compile(r"kyocera", _re.I), "kyocera"),
    (_re.compile(r"netgear", _re.I), "netgear"),
    (_re.compile(r"linksys", _re.I), "linksys"),
    (_re.compile(r"tp-?link", _re.I), "tplink"),
    (_re.compile(r"d-?link", _re.I), "dlink"),
    (_re.compile(r"mikrotik", _re.I), "mikrotik"),
    (_re.compile(r"openwrt", _re.I), "openwrt"),
    (_re.compile(r"dd-?wrt", _re.I), "ddwrt"),
    (_re.compile(r"glassfish|payara", _re.I), "glassfish"),
    (_re.compile(r"activemq", _re.I), "activemq"),
    (_re.compile(r"sap ?netweaver|sap ?j", _re.I), "sap"),
    (_re.compile(r"elasticsearch", _re.I), "elasticsearch"),
    (_re.compile(r"oracle", _re.I), "oracle"),
    (_re.compile(r"microsoft ?sql|ms ?sql", _re.I), "mssql"),
]


def fingerprint_vendor(text):
    if not text:
        return None
    for rx, vendor in FP_VENDORS:
        if rx.search(text):
            return vendor
    return None


class FormParser(_hp.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            d = {"action": None, "method": "GET", "inputs": []}
            for k, v in attrs:
                if k == "action":
                    d["action"] = v
                elif k == "method":
                    d["method"] = (v or "GET").upper()
            self.forms.append(d)
            self.cur = d
        elif tag == "input" and self.cur is not None:
            self.cur["inputs"].append(dict(attrs))
        elif tag == "button" and self.cur is not None:
            self.cur["inputs"].append(dict(attrs))

    def handle_endtag(self, tag):
        if tag == "form":
            self.cur = None


def find_login_form(body):
    try:
        fp = FormParser()
        fp.feed(body.decode("utf-8", "replace"))
    except Exception:
        return None
    for form in fp.forms:
        if not form["inputs"]:
            continue
        pw = [i for i in form["inputs"]
              if (i.get("type") or "").lower() == "password" and
              i.get("name")]
        if not pw:
            continue
        user = None
        for i in form["inputs"]:
            t = (i.get("type") or "").lower()
            n = (i.get("name") or "").lower()
            if t in ("hidden", "password", "submit", "checkbox", "radio"):
                continue
            if _re.search(r"user|login|email|account|auth|uname|name", n):
                user = i.get("name")
                break
        return {"action": form["action"], "method": form["method"],
                "pwfield": pw[0]["name"], "userfield": user,
                "fields": form["inputs"]}
    return None
# path, severity, title, markers (regex list; None = "non-HTML response")
WEB_PATHS = [
    ("/.env", "high", "Environment/secrets file exposed",
     [r"(?m)^[A-Za-z_][A-Za-z0-9_]*\s*="]),
    ("/.git/config", "high", "Git repository exposed", [r"\[core", r"repositoryformat"]),
    ("/.git/HEAD", "high", "Git repository exposed", [r"(?m)^ref:\s"]),
    ("/.svn/entries", "high", "SVN metadata exposed", None),
    ("/server-status", "medium", "Apache server-status exposed",
     [r"Apache Server Status|Server uptime"]),
    ("/server-info", "medium", "Apache server-info exposed",
     [r"Apache Server Information"]),
    ("/actuator", "medium", "Spring actuator exposed", [r"_links"]),
    ("/actuator/env", "high", "Spring actuator env exposed",
     [r"applicationConfigured|spring|\"profiles\""]),
    ("/actuator/heapdump", "high", "Spring actuator heapdump exposed", None),
    ("/phpinfo.php", "high", "phpinfo page exposed", [r"phpinfo|PHP Version"]),
    ("/info.php", "medium", "PHP info page exposed", [r"phpinfo|PHP Version"]),
    ("/debug/pprof/", "medium", "Go pprof debug endpoint exposed",
     [r"Types of profiles|pprof"]),
    ("/metrics", "medium", "Metrics endpoint exposed", [r"# HELP|# TYPE"]),
    ("/swagger.json", "medium", "API documentation exposed", [r"swagger|openapi"]),
    ("/swagger-ui/", "medium", "Swagger UI exposed", [r"swagger"]),
    ("/api-docs", "medium", "API documentation exposed", [r"swagger|openapi|paths"]),
    ("/graphiql", "medium", "GraphiQL exposed", [r"graphiql"]),
    ("/backup.sql", "high", "Database backup exposed",
     [r"CREATE TABLE|INSERT INTO|-- MySQL|-- phpMyAdmin"]),
    ("/db.sql", "high", "Database backup exposed",
     [r"CREATE TABLE|INSERT INTO|-- MySQL|-- phpMyAdmin"]),
    ("/database.sql", "high", "Database backup exposed",
     [r"CREATE TABLE|INSERT INTO|-- MySQL|-- phpMyAdmin"]),
    ("/dump.sql", "high", "Database backup exposed",
     [r"CREATE TABLE|INSERT INTO|-- MySQL|-- phpMyAdmin"]),
    ("/manager/html", "high", "Tomcat manager exposed",
     [r"Tomcat Web Application Manager|Applications|Deploy"]),
    ("/host-manager/html", "high", "Tomcat host manager exposed",
     [r"Host Manager|Virtual Hosts"]),
    ("/solr", "medium", "Solr admin exposed", [r"Solr Admin"]),
    ("/wp-login.php", "info", "WordPress login reachable", None),
    ("/admin", "info", "Admin path reachable", None),
    ("/login", "info", "Login page reachable", None),
]

# Extended sweep — runs only in aggressive mode (higher request volume).
DIR_LIST_RE = "Index of |Directory Listing|AutoIndex|<title>Index"
AGG_PATHS = [
    ("/actuator/health", "info", "Spring actuator health exposed", [r"status", "UP"]),
    ("/actuator/configprops", "high", "Spring actuator config exposed", [r"configProps|beans"]),
    ("/actuator/beans", "medium", "Spring actuator beans exposed", [r"beans|contexts"]),
    ("/actuator/mappings", "medium", "Spring actuator mappings exposed", [r"dispatcher|servlet"]),
    ("/actuator/httptrace", "medium", "Spring actuator httptrace exposed", [r"principal|method"]),
    ("/actuator/loggers", "medium", "Spring actuator loggers exposed", [r"levels|parentLevel"]),
    ("/actuator/threaddump", "medium", "Spring actuator threaddump exposed", [r"threadId|java\.lang"]),
    ("/actuator/scheduledtasks", "medium", "Spring actuator tasks exposed", [r"cron|fixedDelay"]),
    ("/actuator/shutdown", "medium", "Spring actuator shutdown endpoint present", [r"shutdown"]),
    ("/.DS_Store", "low", "macOS metadata file exposed", None),
    ("/.idea/workspace.xml", "low", "IDE metadata exposed", [r"<project|workspace"]),
    ("/.vscode/", "low", "Editor metadata exposed", [DIR_LIST_RE]),
    ("/backup/", "medium", "Backup directory exposed", [DIR_LIST_RE]),
    ("/backups/", "medium", "Backup directory exposed", [DIR_LIST_RE]),
    ("/dumps/", "medium", "Dump directory exposed", [DIR_LIST_RE]),
    ("/logs/", "medium", "Log directory exposed", [DIR_LIST_RE]),
    ("/config.json", "medium", "Config file exposed",
     [r"\"(password|secret|key|dsn)\"", r"jdbc:", r"mongodb://"]),
    ("/config.php", "medium", "Config file exposed", [r"password|DB_HOST|mysql_connect"]),
    ("/wp-config.php.bak", "high", "WordPress config backup exposed", [r"DB_PASSWORD"]),
    ("/wp-content/debug.log", "high", "WordPress debug log exposed",
     [r"PHP Warning|PHP Stack|Fatal error"]),
    ("/composer.json", "low", "Dependency manifest exposed", [r"\"require\""]),
    ("/package.json", "low", "Dependency manifest exposed", [r"\"dependencies\""]),
    ("/requirements.txt", "low", "Dependency manifest exposed", [r"^\w+=="]),
    ("/.env.example", "medium", "Environment template exposed",
     [r"(SECRET|KEY|PASSWORD|TOKEN)"]),
    ("/source-maps/main.js.map", "low", "Source map exposed", [r"\"sources\"|sourceRoot"]),
    ("/static/js/main.js.map", "low", "Source map exposed", [r"\"sources\"|\"version\""]),
    ("/graphql", "medium", "GraphQL endpoint reachable", [r"\"data\"|graphiql|GraphQL"]),
    ("/api/docs", "medium", "API documentation exposed", [r"openapi|swagger|\"paths\""]),
    ("/jmx/", "medium", "Jolokia JMX endpoint exposed", [r"\"value\"|\"status\""]),
    ("/version", "low", "Version endpoint exposed", [r"version"]),
    ("/health", "info", "Health endpoint exposed", [r"status|healthy|ok"]),
    ("/robots.txt", "info", "robots.txt discloses internal paths", [r"Disallow"]),
    ("/sitemap.xml", "info", "sitemap discloses URL structure", [r"<url>|<loc>"]),
    ("/api", "low", "API index reachable", [r"\"(version|endpoints|documentation)\""]),
    ("/debug", "medium", "Debug endpoint exposed", [r"debug|exception|stack trace"]),
    ("/debug/default/view", "medium", "Yii debug toolbar exposed", [r"Yii|exception|timeline"]),
    ("/_profiler/", "medium", "Symfony profiler exposed", [r"Symfony|profile"]),
    ("/_wdt/", "low", "Symfony web profiler route reachable", None),
    ("/telescope/", "medium", "Laravel Telescope exposed", [r"telescope"]),
    ("/phpmyadmin/", "medium", "phpMyAdmin reachable", [r"phpMyAdmin|PMA"]),
    ("/admin/login", "info", "Admin login reachable", None),
    ("/debug/pprof/goroutine?debug=1", "medium", "Go pprof internals exposed",
     [r"goroutine \d|runtime:"]),
    ("/metrics/cadvisor", "medium", "cAdvisor metrics exposed", [r"container_"]),
    ("/.well-known/security.txt", "info", "security.txt present", [r"Contact|policy"]),
    ("/console", "high", "Debug console reachable", [r"Werkzeug|Interactive Python|traceback"]),
    ("/script", "high", "Jenkins script console reachable",
     [r"eval\(|groovy|Jenkins"]),
    ("/jenkins/", "medium", "Jenkins reachable", [r"Jenkins|Search\\s+for"]),
    ("/sidekiq/api", "medium", "Sidekiq dashboard exposed",
     [r"Processed|Queue\\s+size|Sidekiq"]),
    ("/api/overview", "medium", "RabbitMQ management API exposed",
     [r"\"object_name\"|rabbitmq|queues"]),
    ("/api/version", "low", "Model/runtime version endpoint exposed",
     [r"ollama|\"version\"|runtime"]),
    ("/pods", "medium", "Kubelet pod list exposed",
     [r"\"kind\"|\"pods\"|metadata"]),
]



def _looks_html(body):
    return b"<html" in body[:1024].lower() or b"<!doctype" in body[:256]


def _sev_down(sev, exposed):
    """Loopback-only services get one severity step down for exposure."""
    if exposed:
        return sev
    return {"high": "medium", "medium": "low"}.get(sev, sev)


def web_checks(host, port, tls, is_remote=False, exposed=True):
    """Web/TLS config checks + unauth exposure sweep. Returns vendor hint."""
    vendor = None
    r = http_req(host, port, "/", tls=tls)
    if not r:
        return None
    st, hdr, body = r
    if st is None:
        return None
    title = ""
    m = _re.search(r"<title[^>]*>(.*?)</title>", body[:4096].decode(
        "utf-8", "replace"), _re.I | _re.S)
    if m:
        title = m.group(1).strip()
    server = hdr.get("server", "")
    vendor = fingerprint_vendor(server + " " + title + " " +
                                body[:2048].decode("utf-8", "replace"))
    h = host if is_remote else "local"

    if server:
        has_ver = bool(_re.search(r"\d", server))
        add_finding("low" if has_ver else "info", "web",
                    "Server header discloses software " +
                    ("version" if has_ver else "name"),
                    ("HTTP Server header leaks the exact build/version."
                     if has_ver else
                     "HTTP Server header names the software but not the "
                     "version: less useful to an attacker, still useful for "
                     "fingerprinting."),
                    ["Server: %s (port %d)" % (server, port)],
                    "Disable/reduce Server tokens (e.g. ServerTokens Prod, "
                    "or hide via proxy).", h)
    if hdr.get("x-powered-by"):
        add_finding("low", "web", "Framework disclosure (X-Powered-By)",
                    "X-Powered-By leaks framework/PHP details.",
                    ["X-Powered-By: %s" % hdr["x-powered-by"]],
                    "Remove X-Powered-By header.", h)
    missing = [x for x in ("content-security-policy",
                           "x-content-type-options", "x-frame-options",
                           "referrer-policy") if x not in hdr]
    if missing or (tls and "strict-transport-security" not in hdr):
        key = tuple(sorted(missing + (["strict-transport-security"] if tls
                                      else [])))
        HDR_MISSING.setdefault((h, key), []).append(
            "%d%s" % (port, " over TLS" if tls else ""))
    for ck in hdr.get("set-cookie", "").split("\n"):
        if not ck.strip():
            continue
        low = ck.lower()
        if "httponly" not in low or (tls and "secure" not in low):
            add_finding("low", "web", "Cookie without HttpOnly/Secure flags",
                        "Session cookie missing flags.", [ck.strip()],
                        "Set HttpOnly and Secure on session cookies.", h)
            break
    if b"Index of" in body and b"Parent Directory" in body:
        add_finding(_sev_down("medium", exposed), "web",
                    "Directory listing enabled",
                    "Web server lists directory contents.",
                    ["GET / shows a directory index (port %d)" % port],
                    "Disable autoindex / directory listing.", h)

    # auth channels for the (gated) credential module
    wwwa = hdr.get("www-authenticate", "")
    if str(st) == "401" and wwwa:
        low = wwwa.lower()
        if "basic" in low:
            CHANNELS.append({"type": "basic", "host": host, "port": port,
                             "vendor": vendor, "tls": tls,
                             "note": "HTTP Basic auth on /"})
        else:
            add_finding("info", "web", "Challenge-response auth in use",
                        "HTTP auth scheme detected; credential review is "
                        "manual (not in default list scope).",
                        ["WWW-Authenticate: %s" % wwwa], "", h)
    form = find_login_form(body)
    if form:
        CHANNELS.append({"type": "form", "host": host, "port": port,
                         "vendor": vendor, "tls": tls, "path": "/",
                         "form": form,
                         "note": "Web login form on /"})
        add_finding("info", "web", "Web login form exposed",
                    "Login form reachable without prior auth (normal for "
                    "public apps; included for credential review scope).",
                    ["form action: %s" % (form["action"] or "/")], "", h)
    elif str(st) in (200, 301, 302) and (
            _re.search(r"admin|dashboard|console", title, _re.I)):
        add_finding("info", "web", "Admin/dashboard reachable",
                    "Admin-looking page reachable; verify it requires "
                    "authentication.", ["title: %s" % title],
                    "Ensure authentication is enforced server-side.", h)

    # unauthenticated exposure sweep
    paths = list(WEB_PATHS)
    deep = agg_ok("exposure-deep")
    if deep:
        paths += AGG_PATHS
    for path, sev, title_s, markers in paths:
        r2 = http_req(host, port, path, tls=tls, timeout=4)
        if not r2 or r2[0] != 200:
            continue
        st2, hd2, b2 = r2
        if markers is None:
            if _looks_html(b2):
                continue
            hit = True
        else:
            txt = b2[:32768].decode("utf-8", "replace")
            hit = any(_re.search(mk, txt, _re.I) for mk in markers)
        if not hit:
            continue
        from_agg = deep and path in AGG_PATHS
        add_finding(_sev_down(sev, exposed), "exposure",
                    title_s + " (unauthenticated)",
                    "Path %s is reachable without authentication and looks "
                    "genuine." % path, ["GET %s -> 200 (%d bytes, port %d)%s"
                    % (path, len(b2), port,
                       " [aggressive sweep]" if from_agg else "")],
                    "Restrict/remove the exposed path; rotate any secrets "
                    "found in it immediately.", h,
                    agg="exposure-deep" if from_agg else "")
    agg_http_checks(host, port, tls, h, exposed)
    return vendor
# ---------------------------------------------------------------------------
# AGGRESSIVE HTTP BEHAVIOUR CHECKS — gated behind --aggressive. These send
# non-GET requests / unusual headers, so they can alert WAFs and app logs.
# ---------------------------------------------------------------------------
PROBE_ORIGIN = "https://cfgscan-probe.invalid"
PROBE_HOST = "cfgscan-probe.invalid"
STACK_RE = _re.compile(r"(?i)(traceback \(most recent call last\)|stack trace|"
                       r"at [a-z]+\.[A-Za-z0-9_.$]+\([^\)]*\)|"
                       r"file \"[^\"]+\", line \d+|ReferenceError|TypeError:|"
                       r"internal server error while|Exception in thread)")
DEBUG_RE = _re.compile(r"(?i)(django settings|ALLOWED_HOSTS|SECRET_KEY|"
                       r"debug toolbar|werkzeug|flask development server|"
                       r"yiiframework|symfony debug|laravel stack trace|"
                       r"phpinfo\(\) already loaded)")


def agg_http_checks(host, port, tls, h, exposed):
    """Method, CORS, error-verbosity, header-trust checks (all gated)."""
    def req(path, method="GET", headers=None):
        return http_req(host, port, path, method=method, headers=headers,
                        tls=tls, timeout=4)

    if agg_ok("http-methods"):
        r = req("/", "OPTIONS")
        if r and r[0] in (200, 204):
            allow = (r[1].get("allow") or "").upper()
            risky = [m for m in ("TRACE", "DELETE", "PUT", "PATCH", "CONNECT",
                                 "DEBUG", "COPY", "MOVE", "PROPFIND",
                                 "MKCOL", "PURGE") if m in allow.split()]
            add_finding("info", "web", "OPTIONS reports enabled methods",
                        "HTTP OPTIONS answered without authentication." +
                        (" Risky methods listed: %s." % ", ".join(risky)
                         if risky else ""),
                        ["Allow: %s" % (allow or "(none)"),
                         "probe: --aggressive http-methods"],
                        "Restrict OPTIONS if method disclosure is not "
                        "intended.", h, agg="http-methods")
            if risky:
                add_finding(_sev_down("low", exposed), "web",
                            "Risky HTTP methods enabled",
                            "Server accepts %s (method disclosure; some of "
                            "these allow write operations in app frameworks)."
                            % ", ".join(risky), [", ".join(risky)],
                            "Allow only GET/HEAD/POST (plus PUT/DELETE where "
                            "the API genuinely needs them).", h,
                            agg="http-methods")
        r = req("/", "TRACE")
        if r and r[0] == 200:
            add_finding(_sev_down("medium", exposed), "web",
                        "TRACE method enabled",
                        "TRACE echoed the request: cross-site tracing (XST) "
                        "can capture cookies/credentials via script.",
                        ["TRACE -> 200"], "Disable TRACE (TraceEnable Off).",
                        h, agg="http-methods")

    if agg_ok("http-cors"):
        r = req("/", "GET", {"Origin": PROBE_ORIGIN})
        if r:
            acao = r[1].get("access-control-allow-origin", "")
            acac = r[1].get("access-control-allow-credentials", "")
            if acao == "*" and acac.lower() == "true":
                add_finding(_sev_down("high", exposed), "web",
                            "CORS wildcard with credentials",
                            "Access-Control-Allow-Origin: * together with "
                            "Allow-Credentials: true — any origin can read "
                            "authenticated responses.",
                            ["Origin: %s" % PROBE_ORIGIN, "ACAO: *",
                             "ACAC: %s" % acac],
                            "Never combine a wildcard origin with "
                            "credentials; use an explicit origin allowlist.",
                            h, agg="http-cors")
            elif acao == PROBE_ORIGIN:
                add_finding(_sev_down("medium", exposed), "web",
                            "CORS reflects arbitrary Origin",
                            "An unrelated Origin was echoed back: origin "
                            "validation is absent." +
                            (" Credentials are allowed too." if acac else ""),
                            ["Origin: %s" % PROBE_ORIGIN, "ACAO: %s" % acao],
                            "Validate Origin against a fixed allowlist.", h,
                            agg="http-cors")

    if agg_ok("http-error-verbosity"):
        r = req("/cfgscan-probe-invalid-path", "GET")
        if r and r[0] in (404, 500, 502, 503):
            txt = r[2][:20000].decode("utf-8", "replace")
            if STACK_RE.search(txt) or DEBUG_RE.search(txt):
                add_finding(_sev_down("high" if r[0] == 500 else "medium",
                                      exposed), "web",
                            "Verbose error / debug mode response",
                            "The error page leaks a stack trace or framework "
                            "config. A reachable framework debugger "
                            "(Werkzeug/console, Telescope, profiler) is a "
                            "remote-code-execution path.",
                            ["GET /cfgscan-probe-invalid-path -> %d" % r[0],
                             txt[:300].replace("\n", " ")],
                            "Turn off debug mode; return a generic error page "
                            "and log details server-side.", h,
                            agg="http-error-verbosity")
            elif r[0] == 500:
                add_finding(_sev_down("low", exposed), "web",
                            "Error page leak checked (no leak seen)",
                            "The probe produced a server error without "
                            "leaking a trace or config detail.",
                            ["probe path -> %d" % r[0]], "", h,
                            agg="http-error-verbosity")

    if agg_ok("http-host-header"):
        r = req("/", "GET", {"Host": PROBE_HOST})
        if r and r[0] in (200, 301, 302, 303):
            txt = r[2][:20000].decode("utf-8", "replace")
            if PROBE_HOST in txt:
                add_finding(_sev_down("medium", exposed), "web",
                            "Host header reflected in response body",
                            "The injected Host value appears in the response: "
                            "cache poisoning and password-reset-link attacks "
                            "become possible.",
                            ["Host: %s" % PROBE_HOST,
                             "Location: %s" % (r[1].get("location", "-"))],
                            "Validate Host against an allowlist (server_name "
                            "/ ALLOWED_HOSTS).", h, agg="http-host-header")

    if agg_ok("http-proxy-trust"):
        r = req("/", "GET", {"X-Forwarded-For": "127.0.0.1"})
        if r and "127.0.0.1" in r[2][:20000].decode("utf-8", "replace"):
            add_finding(_sev_down("medium", exposed), "web",
                        "X-Forwarded-For reflected (spoofable client IP)",
                        "The app trusts a client-supplied proxy header: IP "
                        "allowlists, rate limits and audit logs can be "
                        "spoofed.",
                        ["X-Forwarded-For: 127.0.0.1 -> echoed"],
                        "Only trust XFF from a known proxy (set_real_ip_from "
                        "/ TRUSTED_PROXIES).", h, agg="http-proxy-trust")

def collect_inventory():
    inv = {"is_root": os.geteuid() == 0 if hasattr(os, "geteuid") else False}
    try:
        for line in open("/etc/os-release", encoding="utf-8",
                         errors="replace"):
            k, _, v = line.strip().partition("=")
            inv[k] = v.strip('"')
    except Exception:
        pass
    try:
        import platform as _pf
        inv["kernel"] = _pf.release()
    except Exception:
        inv["kernel"] = ""
    # shadow (root only)
    inv["shadow"] = {}
    if inv["is_root"]:
        try:
            for line in open("/etc/shadow", encoding="utf-8",
                             errors="replace"):
                parts = line.strip().split(":")
                if len(parts) >= 8:
                    inv["shadow"][parts[0]] = parts
        except Exception:
            pass
    # users
    inv["users"] = []
    try:
        for line in open("/etc/passwd", encoding="utf-8", errors="replace"):
            parts = line.strip().split(":")
            if len(parts) >= 7:
                inv["users"].append(parts)
    except Exception:
        pass
    return inv


def check_accounts(inv):
    h = "local"
    if not inv["is_root"] and not inv["shadow"]:
        add_finding("info", "accounts", "Run with sudo for full coverage",
                    "/etc/shadow and sudoers need root; some account "
                    "checks were skipped.", [],
                    "Re-run with sudo for complete coverage.", h)
    for parts in inv["users"]:
        name, uid = parts[0], parts[2]
        if uid == "0" and name != "root":
            add_finding("high", "accounts",
                        "Extra UID-0 account (root clone)",
                        "Account %s has UID 0 but is not root." % name,
                        ["%s:x:0" % name],
                        "Remove or rename the UID-0 account; keep only root.",
                        h)
    for name, fields in inv["shadow"].items():
        if fields[1] == "":
            add_finding("critical", "accounts", "Account with EMPTY password",
                        "Account %s has no password (blank shadow field)."
                        % name, [name],
                        "Set a strong password or lock the account "
                        "(passwd -l).", h)
    if inv["shadow"]:
        nologin_shells = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")
        login_cap = [p[0] for p in inv["users"]
                     if p[6] not in nologin_shells and p[6] != ""]
        for name in login_cap:
            f = inv["shadow"].get(name)
            if f and f[4] in ("", "99999") and f[1] not in ("", "!", "*", "!!"):
                add_finding("low", "accounts",
                            "No password aging for login-capable account",
                            "%s allows login and has no password expiry."
                            % name, ["max age: %s" % f[4]],
                            "Set PASS_MAX_DAYS (e.g. 90) and aging policy.",
                            h)
    # service/system accounts that can still log in
    nologin_shells = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "")
    svc = []
    for parts in inv["users"]:
        name, uid, shell = parts[0], parts[2], parts[6]
        if uid == "0" or not uid.isdigit():
            continue
        if int(uid) < 1000 and shell and shell not in nologin_shells:
            svc.append("%s uid=%s shell=%s" % (name, uid, shell))
    if svc:
        add_finding("low", "accounts", "System accounts with a login shell",
                    "Baseline expects service accounts to be non-login "
                    "(nologin/false).", svc[:12],
                    "Set the shell to nologin; give each daemon its own "
                    "account.", h)
    # lockout for password auth (pam faillock/tally)
    rc, out = run("grep -rE 'faillock|pam_tally' /etc/pam.d/ 2>/dev/null "
                  "| head -5")
    if not out:
        rc2, sshd_pa = run("grep -rE '^\\s*PasswordAuthentication\\s+yes' "
                           "/etc/ssh/sshd_config /etc/ssh/sshd_config.d/ "
                           "2>/dev/null | head -3")
        if sshd_pa:
            add_finding("medium", "accounts",
                        "No account lockout for password authentication",
                        "PasswordAuthentication is enabled but no "
                        "faillock/pam_tally lockout is configured; online "
                        "guessing has no per-account brake.",
                        sshd_pa.splitlines()[:2],
                        "Enable pam_faillock (deny=5, unlock after delay) "
                        "for sshd and login.", h)
    # CIS: account/group integrity
    dup_uid, dup_gid, orphan, legacy = [], [], [], []
    by_uid, by_gid = {}, {}
    try:
        for line in open("/etc/group", encoding="utf-8", errors="replace"):
            f = line.strip().split(":")
            if len(f) >= 3:
                by_gid.setdefault(f[2], []).append(f[0])
                if f[0] == "+":
                    legacy.append("group legacy entry: " + line.strip())
    except Exception:
        pass
    for parts in inv["users"]:
        if parts[0] == "+":
            legacy.append("passwd legacy entry: " + ":".join(parts))
        if parts[2].isdigit():
            by_uid.setdefault(int(parts[2]), []).append(parts[0])
        if parts[3].isdigit() and parts[3] not in by_gid:
            orphan.append("%s gid=%s not present in /etc/group" %
                          (parts[0], parts[3]))
    for uid, names in sorted(by_uid.items()):
        if len(names) > 1:
            dup_uid.append("uid %s used by: %s" % (uid, ", ".join(names)))
    for gid, names in sorted(by_gid.items()):
        if len(names) > 1:
            dup_gid.append("gid %s used by groups: %s" % (gid, ", ".join(names)))
    if inv["shadow"]:
        for parts in inv["users"]:
            if parts[0] not in inv["shadow"]:
                orphan.append("%s in /etc/passwd but not in /etc/shadow" %
                              parts[0])
    bad = dup_uid + dup_gid + orphan + legacy
    if bad:
        add_finding("low", "accounts", "Account/group integrity mismatches",
                    "Duplicate UIDs/GIDs, entries missing from shadow, or "
                    "legacy '+' records (NIS-era leftovers) can let an "
                    "unlisted identity inherit access.", bad[:12],
                    "Remove duplicate and legacy entries; keep passwd, group "
                    "and shadow in sync.", h)


def check_ssh(inv):
    h = "local"
    rc, out = run("sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null")
    conf = {}
    if rc == 0 and out:
        for line in out.splitlines():
            bits = line.split()
            if len(bits) >= 2:
                conf[bits[0]] = " ".join(bits[1:])
        src = "sshd -T (effective config)"
    else:
        rc2, out2 = run("cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf"
                        " 2>/dev/null | grep -vE '^\\s*(#|$)'")
        if not out2:
            add_finding("info", "ssh", "SSH server config unreadable",
                        "Could not read effective sshd config (try sudo).",
                        [], "Re-run with sudo for SSH config review.", h)
            return
        for line in out2.splitlines():
            bits = line.strip().split(None, 1)
            if len(bits) == 2:
                conf.setdefault(bits[0].lower(), bits[1])
        src = "sshd_config (static parse)"
    ev = ["source: " + src]
    prl = conf.get("permitrootlogin", "unset").lower()
    if prl in ("yes", "without-password", "prohibit-password"):
        add_finding("medium" if prl == "prohibit-password" else "high",
                    "ssh", "Direct root SSH login permitted",
                    "PermitRootLogin=%s." % prl, ev,
                    "Set PermitRootLogin no (or prohibit-password + "
                    "restricted key list).", h)
    pa = conf.get("passwordauthentication", "unset").lower()
    if pa == "yes":
        add_finding("low", "ssh", "SSH password authentication enabled",
                    "PasswordAuthentication=yes: password guessing is "
                    "possible; prefer key-only auth.", ev,
                    "Prefer keys; if passwords are required, enforce "
                    "faillock + strong policy.", h)
    if conf.get("permitemptypasswords", "no").lower() == "yes":
        add_finding("high", "ssh", "Empty SSH passwords permitted",
                    "PermitEmptyPasswords=yes.", ev,
                    "Set PermitEmptyPasswords no.", h)
    try:
        mat = int(conf.get("maxauthtries", "6"))
        if mat > 6:
            add_finding("low", "ssh", "High MaxAuthTries",
                        "MaxAuthTries=%d (default 6; lower is better)."
                        % mat, ev, "Set MaxAuthTries 3-4.", h)
    except ValueError:
        pass
    lgt = conf.get("logingracetime", "120")
    try:
        if int(lgt.replace("s", "")) > 120:
            add_finding("low", "ssh", "Long LoginGraceTime",
                        "LoginGraceTime=%s." % lgt, ev,
                        "Set LoginGraceTime 30-60.", h)
    except ValueError:
        pass
    # key file permissions
    rc3, out3 = run("find /root /home -maxdepth 3 -name .ssh -type d 2>/dev/null"
                    " | head -20", 20)
    for d in out3.splitlines():
        rc4, o4 = run("stat -c '%a' " + d + "/authorized_keys 2>/dev/null")
        try:
            mode = int(o4.strip(), 8)
        except ValueError:
            mode = 0
        if mode & 0o022:
            add_finding("high", "ssh", ".ssh/authorized_keys writable "
                        "by group/others", "%s/authorized_keys mode %o" %
                        (d, mode), [],
                        "chmod 600; chown to the owner; investigate who "
                        "made it writable.", h)
        rc5, o5b = run("stat -c '%a' " + d + " 2>/dev/null")
        try:
            dmode = int(o5b.strip(), 8)
        except ValueError:
            dmode = 0
        if dmode & 0o022:
            add_finding("medium", "ssh", ".ssh directory writable by "
                        "group/others", d + " mode %o" % dmode, [],
                        "chmod 700 the .ssh directory.", h)
    rc5, o5 = run("find /etc/ssh -xdev -type f -perm -o+w 2>/dev/null "
                  "| head -5")
    for fpath in o5.splitlines():
        add_finding("high", "ssh", "World-writable file under /etc/ssh",
                    fpath, ["mode is group/world writable"],
                    "chmod 600/644 as appropriate; verify integrity "
                    "(dpkg -V openssh-server).", h)
    # cryptographic policy
    WEAK = {
        "ciphers": ("aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc",
                    "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128",
                    "arcfour256"),
        "macs": ("hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
                 "umac-64@openssh.com", "umac-64-etm@openssh.com"),
        "kexalgorithms": ("diffie-hellman-group1-sha1",
                          "diffie-hellman-group14-sha1",
                          "diffie-hellman-group1-sha1-sha256", "gss-group1-sha1"),
        "hostkeyalgorithms": ("ssh-rsa", "dsa", "ssh-dss"),
    }
    for key, weak_vals in WEAK.items():
        val = conf.get(key, "")
        if not val:
            continue
        found = [w for w in weak_vals if w in val.lower().split(",")]
        if found:
            add_finding("medium" if key == "kexalgorithms" else "low", "ssh",
                        "Weak SSH %s allowed" % key,
                        "%s includes deprecated algorithm(s): %s." %
                        (key, ", ".join(found)),
                        ["%s = %s" % (key, val)],
                        "Restrict to modern algorithms (aes256-gcm/chacha20-"
                        "poly1305, hmac-sha2-256-etm or umac-128-etm, "
                        "curve25519-sha256, ssh-ed25519 host keys).", h)
    # operational posture
    opts = [
        ("banner", "none", ("none", "", "unset"), "No login banner: no "
         "usage/legal notice before authentication", "low"),
        ("strictmodes", "yes", "no", "StrictModes off: ssh will accept "
         "loose key/permission hygiene", "medium"),
        ("gatewayports", "no", "yes", "GatewayPorts yes: forwarded ports "
         "bind to all interfaces", "medium"),
        ("permittunnel", "no", "yes", "PermitTunnel yes: tunnel devices can "
         "be created", "medium"),
        ("x11forwarding", "no", "yes", "X11Forwarding on", "low"),
        ("allowagentforwarding", "no", "yes", "Agent forwarding allowed",
         "info"),
        ("permituserenvironment", "no", "yes", "PermitUserEnvironment on: "
         "users can inject environment", "low"),
        ("usedns", "no", "yes", "UseDNS on (reverse-DNS lookups on every "
         "connection)", "info"),
        ("usepam", "yes", "no", "UsePAM off: PAM-based lockout and session "
         "auditing do not apply to SSH logins", "medium"),
    ]
    for key, default, bad, desc, sev in opts:
        val = conf.get(key, "unset")
        badset = bad if isinstance(bad, tuple) else (bad,)
        if str(val).lower() in badset:
            add_finding(sev, "ssh", "SSH option: %s" % key, desc,
                        ["%s = %s" % (key, val)],
                        "Set %s %s." % (key, default), h)
    if conf.get("clientaliveinterval", "0") in ("0", "unset"):
        add_finding("info", "ssh", "No SSH idle timeout",
                    "ClientAliveInterval unset: idle sessions persist.",
                    ["ClientAliveInterval=0"],
                    "Set ClientAliveInterval 300-900 and CountMax 2-3.", h)
    ms = conf.get("maxstartups", "")
    if not ms:
        add_finding("info", "ssh", "MaxStartups at default",
                    "Default 10:30:100; lower it if the host is internet-"
                    "facing.", [], "Set MaxStartups 20:50:100 or lower.", h)
    if not any(conf.get(k) for k in ("allowusers", "allowgroups",
                                     "denyusers", "denygroups")):
        add_finding("info", "ssh", "No SSH user/group allowlist",
                    "Any local account with a password can attempt SSH login.",
                    [], "Restrict with AllowUsers/AllowGroups.", h)
    if conf.get("kbdinteractiveauthentication", "no").lower() == "yes":
        add_finding("low", "ssh", "Keyboard-interactive auth enabled",
                    "KbdInteractiveAuthentication yes (password path is "
                    "reachable even where only keys were intended).",
                    ["KbdInteractiveAuthentication yes"],
                    "Disable unless an explicit OTP/pam path needs it.", h)
    # host key permissions (root)
    hk = run("find /etc/ssh -maxdepth 1 -name '*host_key*' -type f "
             "2>/dev/null | head -6", 20)[1]
    badhk = []
    for f in hk.splitlines():
        m, u, g = _stat(f)
        if m is not None and m & 0o037:
            badhk.append("%s mode %o" % (f, m))
    if badhk:
        add_finding("medium", "ssh", "SSH host keys readable by others",
                    "Host private keys should be 600 root-owned.", badhk,
                    "chmod 600; verify no key was copied.", h)


def check_sudoers(inv):
    h = "local"
    rc, out = run("cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | "
                  "grep -vE '^\\s*(#|$)'")
    if not out:
        add_finding("info", "privilege", "sudoers unreadable",
                    "Could not read sudoers (try sudo).", [],
                    "Re-run with sudo to review sudoers.", h)
        return
    wildcards = []
    writable_cmds = []
    for line in out.splitlines():
        if "NOPASSWD" in line:
            broad = _re.search(r"NOPASSWD:\s*ALL", line) is not None
            add_finding("high" if broad else "medium", "privilege",
                        "sudo NOPASSWD entry%s" % (" (ALL)" if broad else ""),
                        line.strip(), [],
                        "Avoid NOPASSWD; if unavoidable, scope it to "
                        "specific binaries/args.", h)
            if "*" in line.split("NOPASSWD", 1)[1]:
                wildcards.append(line.strip())
            for tok in line.split("NOPASSWD", 1)[1].split():
                if tok.startswith("/"):
                    m, u, g = _stat(tok)
                    if m is not None and (m & 0o022 or (m & 0o020 and
                                            g != u)):
                        writable_cmds.append("%s mode %o (command a NOPASSWD "
                                             "rule runs)" % (tok, m))
        if _re.search(r"^%s+.*ALL=.*ALL|Defaults.*!authenticate", line):
            if VENDOR_DEFAULT_RE.match(line.strip()) and not inv["is_root"]:
                pass
            elif VENDOR_DEFAULT_RE.match(line.strip()):
                add_finding("info", "privilege", "Vendor-default sudo group",
                            "%s is the distribution default (all members of "
                            "the admin group can run anything with a "
                            "password). Review membership rather than the "
                            "rule itself." % line.strip(), [],
                            "Scope sudo rules or restrict group membership.",
                            h)
            else:
                add_finding("medium", "privilege", "Broad sudo rule",
                            line.strip(), [], "Scope sudo rules narrowly.", h)
    if wildcards:
        add_finding("high", "privilege", "Wildcard command in sudoers",
                    "A wildcard command lets the user run any binary in that "
                    "directory (including a planted one).", wildcards[:6],
                    "List explicit command paths; never wildcard a sudo "
                    "command directory.", h)
    if writable_cmds:
        add_finding("high", "privilege", "NOPASSWD command path is writable",
                    "A command sudo runs without a password can be replaced "
                    "by a lower-privileged user.", writable_cmds[:6],
                    "Root-own and chmod 755 the command; move it to a "
                    "controlled directory.", h)
    dflt = "\n".join(l for l in out.splitlines() if l.startswith("Defaults"))
    if "use_pty" not in dflt:
        add_finding("info", "privilege", "sudo without use_pty",
                    "Defaults use_pty is not set (recommended): output and "
                    "logging can be manipulated.", ["no Defaults use_pty"],
                    "Add Defaults use_pty.", h)
    if "env_keep" in dflt and _re.search(r"LD_PRELOAD|PERL5OPT|PYTHONPATH",
                                         dflt, _re.I):
        add_finding("low", "privilege", "sudo env_keep preserves risky "
                    "variables", "Preserving loader/environment variables "
                    "lets a user influence privileged execution.",
                    [dflt[:200]], "Remove LD_PRELOAD/PERL5OPT/PYTHONPATH "
                    "from env_keep.", h)
    if which("visudo"):
        rc2, o2 = run("visudo -c 2>&1 | head -3", 20)
        if o2 and "parse error" in o2.lower():
            add_finding("medium", "privilege", "sudoers syntax error", o2, [],
                    "Fix the syntax before relying on the rule set.", h)
    grp = run("getent group sudo wheel admin 2>/dev/null | head -3", 15)[1]
    if grp:
        for line in grp.splitlines():
            members = line.split(":", 3)[3] if len(line.split(":", 3)) > 3 else ""
            if members:
                add_finding("info", "privilege", "Privileged group members",
                            "Verify each member still needs sudo.",
                            [line.split(":")[0] + ": " + members],
                            "Review quarterly; remove unused members.", h)


def check_fs(inv):
    h = "local"
    rc, out = run("find /etc -xdev \\( -type f -o -type d \\) -perm -o+w "
                  "2>/dev/null | head -20", 40)
    if out:
        add_finding("high", "filesystem", "World-writable entries under /etc",
                    "Configuration files/dirs writable by everyone are an "
                    "immediate tamper path.", out.splitlines()[:10],
                    "chown/chmod to root-only; verify integrity "
                    "(dpkg -V).", h)
    rc, out = run("find /usr /bin /sbin /usr/local /opt -xdev -type f "
                  "-perm -4000 2>/dev/null | head -100", 60)
    expected = set("sudo sudo.ws su passwd chsh chfn newgrp gpasswd mount "
                   "umount fusermount fusermount3 pkexec ping ping6 "
                   "traceroute crontab wall write plocate snap-confine "
                   "ssh-keysign mount.nfs mount.cifs umount.nfs ntfs-3g "
                   "eject doas at qmail-queue postqueue mailq suexec Xorg "
                   "xorg.wrap Xorg.wrap sudoedit unix_chkpwd mlock pppd "
                   "dbus-daemon-launch-helper".split())
    unusual = []
    for f in out.splitlines():
        name = f.rsplit("/", 1)[-1]
        if name not in expected:
            unusual.append(f)
    if unusual:
        add_finding("medium", "filesystem", "Unusual SUID binaries",
                    "SUID binaries outside the common expected set; "
                    "verify each is intentional and vendor-provided.",
                    unusual[:10],
                    "Remove/relax unexpected SUID bits; verify with "
                    "dpkg -V / package ownership.", h)
    rc, out = run("find /etc /usr/local -xdev -type f \\( -nouser -o "
                  "-nogroup \\) 2>/dev/null | head -10", 60)
    if out:
        add_finding("low", "filesystem", "Unowned files",
                    "Files with no valid owner/group.", out.splitlines()[:5],
                    "Assign an owner; investigate the origin.", h)
    path_dirs = (os.environ.get("PATH") or "").split(":")
    writable = []
    seen_pd = set()
    for p in path_dirs:
        if not p or inv["is_root"] or p in seen_pd:
            continue
        seen_pd.add(p)
        try:
            st = os.stat(p)
        except Exception:
            continue
        # Cross-user risk only: others-writable, or group-writable by a
        # group that is NOT the user's private group (gid != uid, the
        # Ubuntu user-private-group scheme).
        if st.st_mode & 0o002 or (st.st_mode & 0o020 and
                                  st.st_gid != st.st_uid):
            writable.append(p + " (mode %o)" % st.st_mode)
    if "." in path_dirs or "" in path_dirs:
        add_finding("medium", "filesystem", "PATH includes '.' or empty entry",
                    "Current-directory/empty PATH entries enable trivial "
                    "binary planting.", [str(path_dirs)],
                    "Remove '.' and empty entries from PATH.", h)
    if writable:
        add_finding("medium", "filesystem", "Writable directories in PATH",
                    "Current user can write into PATH directories "
                    "(binary planting).", writable[:5],
                    "Restrict write access to PATH directories.", h)
    rc, out = run("find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/"
                  "cron.weekly /etc/cron.monthly -xdev -perm -o+w "
                  "2>/dev/null | head -5", 20)
    if out:
        add_finding("high", "filesystem", "World-writable cron entries",
                    out.splitlines()[:5], [],
                    "Root-own cron files; 755 dirs / 644 files.", h)


SYSCTL_BASELINE = [
    # path, name, rule, description, severity when below baseline
    ("/proc/sys/kernel/kptr_restrict", "kernel.kptr_restrict", ">=2",
     "Kernel pointers hidden (1 is the minimum, 2 the baseline)", "low"),
    ("/proc/sys/kernel/dmesg_restrict", "kernel.dmesg_restrict", ">=1",
     "dmesg restricted to privileged users", "low"),
    ("/proc/sys/kernel/perf_event_paranoid", "kernel.perf_event_paranoid",
     ">=2", "perf restricted against ring-0 probing", "low"),
    ("/proc/sys/kernel/yama/ptrace_scope", "kernel.yama.ptrace_scope", ">=1",
     "ptrace restricted to children (credential theft from memory)", "low"),
    ("/proc/sys/fs/suid_dumpable", "fs.suid_dumpable", "in 0,2",
     "SUID core dumps disabled (0) or restricted to an owner-only directory "
     "(2); value 1 is the unsafe mode", "low"),
    ("/proc/sys/kernel/randomize_va_space", "kernel.randomize_va_space",
     "==2", "Full ASLR", "low"),
    ("/proc/sys/kernel/sysrq", "kernel.sysrq", "==0",
     "Magic SysRq fully off; a non-zero value is a partial mask that still "
     "allows console-triggered actions", "low"),
    ("/proc/sys/kernel/unprivileged_bpf_disabled",
     "kernel.unprivileged_bpf_disabled", ">=1",
     "Unprivileged eBPF blocked", "low"),
    ("/proc/sys/kernel/kexec_load_disabled", "kernel.kexec_load_disabled",
     "==1", "Runtime kernel replacement blocked (breaks kdump)", "info"),
    ("/proc/sys/kernel/modules_disabled", "kernel.modules_disabled", "==1",
     "Dynamic module loading blocked", "info"),
    ("/proc/sys/net/core/bpf_jit_harden", "net.core.bpf_jit_harden", "==2",
     "eBPF JIT hardened", "info"),
    ("/proc/sys/vm/unprivileged_userfaultfd", "vm.unprivileged_userfaultfd",
     "==0", "Unprivileged userfaultfd disabled", "low"),
    ("/proc/sys/dev/tty/ldisc_autoload", "dev.tty.ldisc_autoload", "==0",
     "TTY line disciplines not auto-loaded", "info"),
    ("/proc/sys/fs/protected_symlinks", "fs.protected_symlinks", "==1",
     "Symlink restrictions in world-writable dirs", "low"),
    ("/proc/sys/fs/protected_hardlinks", "fs.protected_hardlinks", "==1",
     "Hardlink restrictions in world-writable dirs", "low"),
    ("/proc/sys/fs/protected_fifos", "fs.protected_fifos", ">=2",
     "FIFO protection in world-writable dirs", "low"),
    ("/proc/sys/fs/protected_regular", "fs.protected_regular", ">=2",
     "Regular-file protection in world-writable dirs", "low"),
    ("/proc/sys/user/max_user_namespaces", "user.max_user_namespaces", "==0",
     "Unprivileged user namespaces disabled (breaks rootless containers/"
     "Flatpak — verify before setting)", "info"),
    ("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "==0",
     "IP forwarding off on non-routers", "low"),
    ("/proc/sys/net/ipv4/conf/all/send_redirects",
     "net.ipv4.conf.all.send_redirects", "==0",
     "ICMP redirects not sent", "low"),
    ("/proc/sys/net/ipv4/conf/all/accept_redirects",
     "net.ipv4.conf.all.accept_redirects", "==0",
     "ICMP redirects not accepted", "low"),
    ("/proc/sys/net/ipv6/conf/all/accept_redirects",
     "net.ipv6.conf.all.accept_redirects", "==0",
     "IPv6 redirects not accepted", "low"),
    ("/proc/sys/net/ipv4/conf/all/accept_source_route",
     "net.ipv4.conf.all.accept_source_route", "==0",
     "Source routing rejected", "low"),
    ("/proc/sys/net/ipv4/conf/all/rp_filter", "net.ipv4.conf.all.rp_filter",
     "==1", "Reverse path filtering on", "low"),
    ("/proc/sys/net/ipv4/conf/all/log_martians",
     "net.ipv4.conf.all.log_martians", "==1",
     "Martian packets logged", "info"),
    ("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts",
     "net.ipv4.icmp_echo_ignore_broadcasts", "==1",
     "Broadcast ICMP echo ignored", "low"),
    ("/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses",
     "net.ipv4.icmp_ignore_bogus_error_responses", "==1",
     "Bogus ICMP error responses ignored", "low"),
    ("/proc/sys/net/ipv4/tcp_syncookies", "net.ipv4.tcp_syncookies", "==1",
     "SYN cookies on (SYN-flood resistance)", "low"),
    ("/proc/sys/net/ipv4/tcp_synack_retries", "net.ipv4.tcp_synack_retries",
     "<=5", "SYN-ACK retries limited", "info"),
    ("/proc/sys/net/ipv4/conf/all/forward_broadcasts",
     "net.ipv4.conf.all.forward_broadcasts", "==0",
     "Broadcast forwarding off", "info"),
    ("/proc/sys/net/ipv4/conf/all/accept_ra", "net.ipv4.conf.all.accept_ra",
     "==0", "Router advertisements not accepted on non-routers", "info"),
    ("/proc/sys/kernel/core_pattern", "kernel.core_pattern", "safe",
     "Core pattern must not pipe to a program an attacker can point at",
     "info"),
]


def _sysctl_ok(val, rule):
    if rule == "safe":
        return not val.startswith("|")
    try:
        v = int(val)
    except ValueError:
        return True
    if rule.startswith("in "):
        return v in [int(x) for x in rule[3:].split(",")]
    if rule.startswith(">="):
        return v >= int(rule[2:])
    if rule.startswith("<="):
        return v <= int(rule[2:])
    return v == int(rule[2:])


def check_hardening(inv):
    h = "local"
    weak = []
    infos = []
    for path, name, rule, desc, sev in SYSCTL_BASELINE:
        try:
            val = open(path, encoding="utf-8", errors="replace").read().strip()
        except Exception:
            continue
        if not _sysctl_ok(val, rule):
            (weak if sev == "low" else infos).append(
                (sev, name, val, rule, desc))
    if weak:
        add_finding("low", "hardening", "Kernel/network hardening below "
                    "baseline", "%d sysctl values below the security baseline "
                    "(defence-in-depth gaps)." % len(weak),
                    ["%s = %s (baseline %s) — %s" % (n, v, r, d)
                     for sev, n, v, r, d in weak][:14],
                    "Set in /etc/sysctl.d/90-hardening.conf; verify each "
                    "exception is documented.", h)
    if infos:
        add_finding("info", "hardening", "Hardening options at their default",
                    "These controls are not set to the stricter baseline "
                    "value; several have real operational tradeoffs (kdump, "
                    "rootless containers, routing).",
                    ["%s = %s (baseline %s) — %s" % (n, v, r, d)
                     for sev, n, v, r, d in infos][:14],
                    "Decide per host role, then persist in sysctl.d.", h)
    aa = None
    try:
        aa = open("/sys/module/apparmor/parameters/enabled").read().strip()
    except Exception:
        pass
    se = os.path.exists("/sys/fs/selinux/enforce")
    if (aa == "N" or aa is None) and not se:
        add_finding("medium", "hardening", "No mandatory access control "
                    "active", "Neither AppArmor nor SELinux is enforcing; "
                    "process isolation depends on ordinary permissions only.",
                    ["apparmor: %s" % aa, "selinux: %s" % se],
                    "Enable/repair AppArmor (Ubuntu default) or SELinux.",
                    h)
    elif se:
        m = _read_first("/sys/fs/selinux/enforce")
        add_finding("info", "hardening", "SELinux state", "enforce=%s" %
                    (m or "n/a"), [], "Keep enforcing; profile services "
                    "rather than disabling.", h)
    elif aa == "Y":
        prof = run("aa-status 2>/dev/null | grep -E 'module is loaded|"
                   "profiles are loaded|profiles are in|processes have' | head -12",
                   20)[1]
        add_finding("info", "hardening", "AppArmor state",
                    prof.replace("\n", " ") if prof else "enabled (status "
                    "needs root)", [], "Ensure profiles are enforced, not "
                    "complain, for network services.", h)
        cm = _re.search(r"(\d+) profiles are in complain mode", prof)
        if cm and int(cm.group(1)) > 0:
            add_finding("low", "hardening", "AppArmor profiles in complain "
                        "mode", "Complain-mode profiles log violations but do "
                        "not block them, so a confined service is effectively "
                        "unprotected until the profile is enforced.",
                        ["%s profile(s) in complain mode" % cm.group(1)],
                        "Move profiles to enforce mode (aa-enforce) once the "
                        "allowed behaviour is known.", h)
    lockdown = _read_first("/sys/kernel/security/lockdown")
    if lockdown:
        add_finding("info", "hardening", "Lockdown mode", lockdown, [],
                    "confidentiality is the strictest posture.", h)


# ---------------------------------------------------------------------------
# Best-practice baseline modules (CIS-style, distro-conformant, read-only).
# ---------------------------------------------------------------------------
PQ_RECOMMENDED = {"minlen": 14, "minclass": 4, "dictcheck": 1,
                  "enforce_for_root": 1, "maxrepeat": 3,
                  "maxclassrepeat": 4}


def _conf_pairs(path):
    d = {}
    try:
        for line in open(path, encoding="utf-8", errors="replace"):
            line = line.split("#")[0].strip()
            if not line:
                continue
            k, _, v = line.partition("=")
            if k.strip():
                d[k.strip()] = v.strip().strip('"')
    except Exception:
        pass
    return d


def check_password_policy(inv):
    h = "local"
    pwq = _conf_pairs("/etc/security/pwquality.conf")
    pam_pw = run("grep -rh 'pam_pwquality\\|pam_cracklib' /etc/pam.d/ "
                 "2>/dev/null | head -3")[1]
    if not pwq and not pam_pw:
        add_finding("medium", "policy", "No password-quality enforcement",
                    "Neither /etc/security/pwquality.conf nor a "
                    "pam_pwquality/pam_cracklib rule in the PAM stack; any "
                    "password a user can type is accepted.", [],
                    "Enable pam_pwquality (minlen>=14, minclass>=4, "
                    "dictcheck=1, enforce_for_root).", h)
    elif pwq:
        mn = int(pwq.get("minlen", "8") or 8)
        if mn < 8:
            add_finding("medium", "policy", "Weak password minimum length",
                        "pwquality minlen=%d (minimum acceptable 8, "
                        "recommended %d)." % (mn, PQ_RECOMMENDED["minlen"]),
                        ["minlen=%d" % mn], "Set minlen >= 14.", h)
        elif mn < PQ_RECOMMENDED["minlen"]:
            add_finding("low", "policy", "Password minimum length below "
                        "CIS recommendation", "pwquality minlen=%d "
                        "(CIS recommends %d)." % (mn, PQ_RECOMMENDED["minlen"]),
                        ["minlen=%d" % mn], "Raise minlen to 14.", h)
        mc = int(pwq.get("minclass", "0") or 0)
        if mc < 3:
            add_finding("medium" if mc == 0 else "low", "policy",
                        "Password character-class requirement",
                        "pwquality minclass=%d (recommended %d)." %
                        (mc, PQ_RECOMMENDED["minclass"]), ["minclass=%d" % mc],
                        "Set minclass >= 4.", h)
        if pwq.get("dictcheck", "1") in ("0", ""):
            add_finding("low", "policy", "Dictionary check disabled",
                        "pwquality dictcheck=0: dictionary words accepted.",
                        ["dictcheck=0"], "Set dictcheck=1.", h)
        if not pwq.get("enforce_for_root"):
            add_finding("low", "policy", "Password policy not enforced for root",
                        "enforce_for_root is not set: root can use any "
                        "password.", ["enforce_for_root missing"],
                        "Set enforce_for_root in pwquality.conf.", h)
    # PAM "nullok" allows empty passwords
    nullok = run("grep -rn 'nullok' /etc/pam.d/ 2>/dev/null | head -5")[1]
    if nullok:
        add_finding("medium", "policy", "PAM allows empty passwords (nullok)",
                    "A PAM stack line uses nullok, so an account with no "
                    "password can log in.", nullok.splitlines()[:3],
                    "Remove nullok (or drop it from the auth stack).", h)
    # faillock specifics
    fl = _conf_pairs("/etc/security/faillock.conf")
    if fl:
        deny = fl.get("deny", "")
        if deny in ("", "0"):
            add_finding("medium", "policy", "Faillock denies nothing",
                        "faillock.conf deny=%s: lockout configured but never "
                        "triggers." % (deny or "unset"), ["deny=%s" % deny],
                        "Set deny=5 (and unlock_time=600 or a review "
                        "window).", h)
        elif int(deny) > 10:
            add_finding("low", "policy", "Faillock threshold high",
                        "deny=%s (5 is the usual production value)." % deny,
                        ["deny=%s" % deny], "Lower deny to 5.", h)
        if fl.get("admin_exempt"):
            add_finding("medium", "policy", "Faillock admin exemption",
                        "admin_exempt lists accounts that bypass lockout.",
                        ["admin_exempt=%s" % fl["admin_exempt"]],
                        "Remove exemptions or document why they exist.", h)
        if not fl.get("even_deny_root"):
            add_finding("info", "policy", "Faillock does not lock root",
                        "even_deny_root is not set: root is exempt from "
                        "lockout (typical, but means root guessing has no "
                        "brake).", ["even_deny_root missing"],
                        "Prefer key-only SSH for root; consider "
                        "even_deny_root.", h)
    else:
        tally = run("grep -rn 'pam_faillock\\|pam_tally2' /etc/pam.d/ "
                    "2>/dev/null | head -3")[1]
        if tally and not which("faillock"):
            add_finding("low", "policy", "Faillock in PAM but no config file",
                        "PAM references faillock/tally but "
                        "/etc/security/faillock.conf is absent, so defaults "
                        "apply.", tally.splitlines()[:2],
                        "Create /etc/security/faillock.conf with explicit "
                        "deny/unlock_time.", h)
    # login.defs
    ld = _conf_pairs("/etc/login.defs")
    if ld:
        try:
            pmd = int(ld.get("PASS_MAX_DAYS", "99999"))
        except ValueError:
            pmd = 99999
        if pmd >= 99999:
            add_finding("low", "policy", "No password ageing in login.defs",
                        "PASS_MAX_DAYS=%s: passwords never expire." % pmd,
                        ["PASS_MAX_DAYS=%s" % pmd],
                        "Set PASS_MAX_DAYS (90 is a common policy) or "
                        "document why ageing is off.", h)
        um = ld.get("UMASK", "")
        if not um:
            add_finding("info", "policy", "login.defs UMASK not set",
                        "No UMASK in login.defs; new sessions inherit the "
                        "build default (usually 022), so files are "
                        "world-readable.", ["UMASK not set"],
                        "Set UMASK 027 in /etc/login.defs (and systemd "
                        "UMask) if you want the stricter default.", h)
        else:
            try:
                umv = int(um, 8)
            except ValueError:
                umv = 0o22
            if umv & 0o007:
                add_finding("low", "policy", "Default umask too permissive",
                            "login.defs UMASK=%s: new files are "
                            "world-readable." % um, ["UMASK=%s" % um],
                            "Set UMASK 027 (or 077) for server use.", h)
        env_path = ld.get("ENV_PATH", "")
        if "." in env_path.split(":") or ":." in env_path:
            add_finding("medium", "policy", "login.defs PATH contains '.'",
                        "ENV_PATH includes the current directory.",
                        ["ENV_PATH=%s" % env_path], "Remove '.' from PATH.",
                        h)
    # effective umask from profile files
    up = run("grep -rhE '^[^#]*\\bumask\\s' /etc/profile /etc/profile.d/ "
            "/etc/bash.bashrc 2>/dev/null | head -5")[1]
    if not up:
        add_finding("info", "policy", "No umask set in profile files",
                    "Login umask comes from the default (022), so new files "
                    "are world-readable.", ["no umask line found"],
                    "Set umask 027 in /etc/profile or systemd UMask.", h)
    # cron access control
    if not os.path.exists("/etc/cron.allow") and not os.path.exists(
            "/etc/cron.deny"):
        add_finding("low", "policy", "No cron allow/deny list",
                    "Neither /etc/cron.allow nor /etc/cron.deny exists; on "
                    "Debian/Ubuntu every local user may schedule jobs "
                    "(cronie restricts to root).", [],
                    "Create /etc/cron.allow with the accounts that need it "
                    "(mode 640).", h)
    for f in ("/etc/cron.allow", "/etc/cron.deny", "/etc/at.allow",
             "/etc/at.deny"):
        m, u, g = _stat(f)
        if m is not None and (m & 0o022 or m & 0o020):
            add_finding("low", "policy", "Cron access list group/world "
                        "writable", "%s mode %o" % (f, m), [],
                        "chmod 640; keep root-owned.", h)
    # world-readable shell history (secrets leak)
    hist = run("find /root /home -maxdepth 2 -name '.bash_history' -o "
               "-name '.zsh_history' 2>/dev/null | head -10")[1]
    bad_hist = []
    for f in hist.splitlines():
        m, u, g = _stat(f)
        if m is not None and m & 0o037:
            bad_hist.append("%s mode %o" % (f, m))
    if bad_hist:
        add_finding("low", "policy", "Shell history readable by others",
                    "Command history can contain tokens/URLs with secrets.",
                    bad_hist[:6], "chmod 600 the history files.", h)


# Only the bits that are NOT allowed are checked, so the vendor-expected
# group-read (shadow group, sudoers group) is not reported as a finding.
CORE_FILES = [
    ("/etc/passwd", 0o022, "644 root:root expected"),
    ("/etc/group", 0o022, "644 root:root expected"),
    ("/etc/shadow", 0o026, "640 root:shadow expected (shadow group read ok)"),
    ("/etc/gshadow", 0o026, "640 root:shadow expected (shadow group read ok)"),
    ("/etc/sudoers", 0o027, "440 root:root expected"),
    ("/etc/crontab", 0o022, "644 root:root expected"),
    ("/etc/ssh/sshd_config", 0o022, "644 root-owned expected"),
    ("/etc/issue", 0o022, "no group/other write"),
    ("/etc/issue.net", 0o022, "no group/other write"),
    ("/etc/securetty", 0o022, "no group/other write"),
    ("/etc/sysctl.conf", 0o022, "no group/other write"),
    ("/etc/security/pwquality.conf", 0o022, "no group/other write"),
    ("/etc/security/faillock.conf", 0o022, "no group/other write"),
    ("/etc/login.defs", 0o022, "no group/other write"),
]
VENDOR_DEFAULT_RE = _re.compile(r"^%(sudo|admin|wheel)	+ALL=\(ALL(:ALL)?\) ALL$")
SYSTEM_DIRS = ("/etc", "/srv", "/opt", "/usr", "/bin", "/sbin", "/boot",
               "/root", "/var/lib", "/var/www", "/run", "/var/spool")
CORE_DIRS = ["/etc/pam.d", "/etc/sudoers.d", "/etc/cron.d",
            "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
            "/etc/cron.monthly", "/etc/systemd/system", "/etc/modprobe.d",
            "/etc/sysctl.d", "/etc/audit", "/etc/audit/rules.d",
            "/etc/rsyslog.d", "/etc/ssh/sshd_config.d"]


def check_core_file_perms(inv):
    h = "local"
    bad = []
    for path, maxbits, note in CORE_FILES:
        m, u, g = _stat(path)
        if m is None:
            continue
        if m & maxbits:
            bad.append("%s mode %o (%s)" % (path, m, note))
    if bad:
        add_finding("high" if any("/shadow" in b or "/gshadow" in b or
                                  "/sudoers" in b for b in bad) else "medium",
                    "filesystem", "Critical file permissions off baseline",
                    "Group/others can read or write security-critical files.",
                    bad[:12], "Restore owner/group/mode (dpkg -V to check "
                    "package integrity).", h)
    badd = []
    for d in CORE_DIRS:
        m, u, g = _stat(d)
        if m is None:
            continue
        if m & 0o022:
            badd.append("%s mode %o (group/others can write: config tamper "
                        "path)" % (d, m))
    if badd:
        add_finding("high", "filesystem", "Group/world-writable config "
                    "directories", "A non-root account can modify files that "
                    "privileged processes read or execute.", badd[:12],
                    "chmod g-w,o-w; keep root ownership.", h)
    # sticky bit on world-writable dirs, and world-writable dirs without it
    rc, out = run("find / -xdev -type d -perm -0002 ! -perm -1000 "
                  "2>/dev/null | head -15", 60)
    if out and inv["is_root"]:
        add_finding("medium", "filesystem", "World-writable directories "
                    "without sticky bit", "Users can delete or replace each "
                    "other's files in these directories.", out.splitlines()[:15],
                    "Add the sticky bit (chmod 1777) or restrict to a group "
                    "with 2770.", h)
    rc, out = run("find / -xdev -type f -perm -0002 2>/dev/null | head -25",
                  60)
    if out and inv["is_root"]:
        sysfiles, userfiles = [], []
        for f in out.splitlines():
            (sysfiles if f.startswith(SYSTEM_DIRS) else userfiles).append(f)
        if sysfiles:
            add_finding("high", "filesystem",
                        "World-writable files in system paths",
                        "Any local user can change these files — a "
                        "privilege-escalation and tampering path.",
                        sysfiles[:15], "Restrict to owner-only write.", h)
        if userfiles:
            add_finding("low", "filesystem",
                        "World-writable files in user/temp areas",
                        "Lower risk than system files, but other users can "
                        "still modify them (lock/cache files are usually the "
                        "cause).", userfiles[:15],
                        "Restrict to owner-only write (or 660 with a group).",
                        h)
    # SUID/SGID outside the expected set (SUID in writable dirs is worse)
    rc, out = run("find /tmp /var/tmp /home /srv /opt -xdev -type f "
                  "-perm -4000 2>/dev/null | head -10", 60)
    if out:
        add_finding("high", "filesystem", "SUID binaries outside system "
                    "directories", "SUID bits in writable/variable areas are "
                    "a classic privilege-escalation path.", out.splitlines()[:10],
                    "Remove the SUID bit; verify with the package manager.",
                    h)
    suid_expected = set("chfn chsh fusermount3 gpasswd mount newgrp passwd su "
                        "sudo sudo.ws umount pkexec ntfs-3g pppd "
                        "dbus-daemon-launch-helper ssh-keysign Xorg.wrap".split())
    sgid_expected = set("crontab lchk write groups chown shm umount newgrp "
                        "systemd-exec dbus-daemon-launch-helper chage expiry "
                        "unix_chkpwd pam_extrausers_chkpwd ssh-agent".split())
    expected = suid_expected | sgid_expected
    rc, out = run("find /usr/bin /usr/sbin /bin /sbin /usr/lib /usr/libexec "
                  "-xdev -type f \\( -perm -4000 -o -perm -2000 \\) "
                  "2>/dev/null | head -60", 90)
    files = out.splitlines()
    odd = [f for f in files if f.rsplit("/", 1)[-1] not in expected]
    if odd:
        attribution = run("dpkg -S " + " ".join("'" + f + "'" for f in odd[:20]) +
                          " 2>/dev/null | head -20", 60)[1]
        lines = []
        for f in odd[:12]:
            pkg = ""
            for ln in attribution.splitlines():
                if ln.endswith(f) or (f in ln and ":" in ln):
                    pkg = ln.split(":", 1)[0]
                    break
            lines.append("%s (%s)" % (f, pkg or "no package attribution"))
        add_finding("low", "filesystem",
                    "SUID/SGID binaries outside the vendor-expected set",
                    "Privileged-mode binaries widen the escalation surface. "
                    "These are not in the expected set; the package name is "
                    "shown so each can be verified against the package manager "
                    "rather than assumed to be a problem.",
                    lines, "Confirm each is vendor-provided (dpkg -S); remove "
                    "the privileged bit if the package does not need it.", h)
    # home directories readable by others
    bad_home = []
    for parts in inv["users"]:
        home = parts[5] if len(parts) > 5 else ""
        uid = parts[2]
        if not home.startswith("/") or not uid.isdigit():
            continue
        if int(uid) < 1000 and int(uid) != 0:
            continue
        m, u, g = _stat(home)
        if m is None:
            continue
        if m & 0o005:
            bad_home.append("%s mode %o (owner uid %d)" % (home, m, u))
    if bad_home:
        add_finding("low", "filesystem", "Home directories readable by others",
                    "Home directories should be 700/750 so other users cannot "
                    "browse config and credential files.", bad_home[:10],
                    "chmod 700 (or 750) the home directory.", h)
    # private keys / secret files readable by others
    rc, out = run("find /etc /root /home /srv /opt -xdev -maxdepth 4 -type f "
                  "\\( -name '*.key' -o -name '*.pem' -o -name 'id_rsa*' -o "
                  "-name 'id_ed25519' -o -name '*.p12' -o -name '*.jks' -o "
                  "-name '.pgpass' -o -name '.my.cnf' -o -name '.env' -o "
                  "-name 'credentials' -o -name '*.secret' -o -name "
                  "kubeconfig -o -name '*.kubeconfig' \\) -perm -o+r "
                  "2>/dev/null | head -25", 60)
    keys = []
    for f in out.splitlines():
        try:
            data = open(f, "rb").read(4096)
        except Exception:
            continue
        # public certificates are not secret material
        if b"BEGIN CERTIFICATE" in data:
            continue
        if b"PRIVATE KEY" in data or any(
                pat in f.lower() for pat in ("id_rsa", "id_ed25519", ".pgpass",
                                             ".my.cnf", ".env", "credentials",
                                             "kubeconfig", ".secret", ".p12",
                                             ".jks")):
            m, u, g = _stat(f)
            keys.append("%s mode %o" % (f, m))
    if keys:
        add_finding("medium", "filesystem", "Secret/key files readable by "
                    "others", "Group/others can read credential or private-key "
                    "material (public certificates excluded).", keys[:15],
                    "chmod 600 and restrict ownership.", h)


MOUNT_RULES = [("/tmp", "nodev,nosuid,noexec"), ("/var/tmp", "nodev,nosuid,noexec"),
               ("/dev/shm", "nodev,nosuid"), ("/home", "nodev,nosuid"),
               ("/var", "nodev,nosuid"), ("/var/log", "nodev,nosuid"),
               ("/var/log/audit", "nodev,nosuid,noexec"), ("/run", "nodev,nosuid")]
SEPARATE_MOUNTS = ["/tmp", "/var", "/var/log", "/var/log/audit", "/home"]


def check_mount_options(inv):
    h = "local"
    rc, out = run("findmnt -rn -o TARGET,OPTIONS 2>/dev/null", 20)
    if not out:
        add_finding("info", "filesystem", "Mount options not verified",
                    "findmnt unavailable; mount-option checks skipped.", [],
                    "Install/utilise findmnt for mount review.", h)
        return
    mounts = {}
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            mounts[parts[0]] = parts[1]
    sep_missing = []
    opt_bad = []
    for path, need in MOUNT_RULES:
        opts = mounts.get(path)
        if opts is None:
            if path in SEPARATE_MOUNTS:
                sep_missing.append(path)
            continue
        missing = [o for o in need.split(",") if o not in opts.split(",")]
        if missing:
            opt_bad.append("%s: missing %s (%s)" % (path, ",".join(missing),
                                                     opts))
    if opt_bad:
        add_finding("medium" if any("/tmp" in b or "audit" in b for b in opt_bad)
                    else "low", "filesystem", "Mount options below baseline",
                    "Executable/SUID code can run from these mount points.",
                    opt_bad[:10], "Add nodev/nosuid/noexec in fstab (tmpfs "
                    "with these options is the usual production choice).", h)
    if sep_missing:
        add_finding("info", "filesystem", "No separate partition for "
                    "hardening mounts", "Baseline benchmarks expect these on "
                    "their own mount: " + ", ".join(sep_missing), [],
                    "Plan at build time; retrofitting needs a maintenance "
                    "window.", h)
    if "/tmp" in mounts:
        m, u, g = _stat("/tmp")
        if m is not None and not (m & 0o1000):
            add_finding("high", "filesystem", "/tmp without the sticky bit",
                        "World-writable /tmp without sticky bit (%o): users "
                        "can delete each other's files." % m, ["/tmp mode %o" % m],
                        "chmod 1777 /tmp.", h)


def check_kernel_modules(inv):
    h = "local"
    CIS_MODULES = ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf",
                   "usb-storage", "squashfs", "overlay", "firewire-core",
                   "can", "bluetooth"]
    PROTOCOL_MODULES = ["dccp", "sctp", "tipc", "rds"]
    in_use_context = {"squashfs": "snap/flatpak", "overlay": "container "
                      "runtimes", "bluetooth": "Bluetooth hardware",
                      "can": "CAN bus hardware", "usb-storage": "USB storage"}
    conf = run("cat /etc/modprobe.d/*.conf 2>/dev/null | grep -iE "
               "'install|blacklist|deny' | head -60", 20)[1]
    conf_low = conf.lower()
    has_snap = bool(run("ls /snap 2>/dev/null | head -1")[1])
    has_container = bool(run("ls /var/lib/docker 2>/dev/null | head -1")[1] or
                         run("ls /run/containerd 2>/dev/null | head -1")[1])
    disabled, loaded, not_disabled = [], [], []
    for mod in CIS_MODULES + PROTOCOL_MODULES:
        if ("install %s /bin/true" % mod) in conf_low or \
                ("install %s /bin/false" % mod) in conf_low:
            disabled.append(mod)
            continue
        if os.path.exists("/sys/module/" + mod):
            loaded.append(mod)
            continue
        exempt = (mod == "squashfs" and has_snap) or (mod == "overlay" and
                                                       has_container)
        if not exempt:
            not_disabled.append(mod)
    if not_disabled:
        add_finding("low", "hardening", "Unused filesystem/protocol modules "
                    "can still load", "CIS baseline disables these; nothing "
                    "on this host appears to need them.", not_disabled[:14],
                    "install <module> /bin/true in /etc/modprobe.d/CIS.conf.",
                    h)
    if disabled:
        add_finding("info", "hardening", "Kernel modules disabled (baseline ok)",
                    "Disabled via modprobe.d: " + ", ".join(sorted(disabled)),
                    [], "", h)
    inuse = []
    for mod in loaded:
        inuse.append("%s%s" % (mod, " (in use, expected for %s)" %
                               in_use_context.get(mod, "this host")))
    if inuse:
        add_finding("info", "hardening", "Modules currently loaded that the "
                    "baseline would disable", "Verify each is intentional: "
                    "module loading is a root-equivalent capability.", inuse,
                    "If a module is not needed, disable it via modprobe.d; "
                    "consider kernel.modules_disabled on fixed-function hosts "
                    "(needs a reboot and preloaded modules).", h)
    # signed-module enforcement / lockdown
    md = run("sysctl -n kernel.modules_disabled 2>/dev/null", 10)[1]
    sig = run("grep -cE '^install .*/bin/true' /etc/modprobe.d/*.conf "
              "2>/dev/null | head -5")[1]
    add_finding("info", "hardening", "Module loading & lockdown state",
                "modules_disabled=%s; modprobe.d 'install ... /bin/true' "
                "entries=%s; lockdown=%s." % (md or "0", sig or "0",
                _read_first("/sys/kernel/security/lockdown") or "n/a"), [],
                "Signed-module enforcement (CONFIG_MODULE_SIG_FORCE) plus "
                "lockdown=confidentiality is the production posture.", h)


def _read_first(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read().strip()
    except Exception:
        return ""


def check_boot_integrity(inv):
    h = "local"
    cfg = "/boot/config-" + (inv.get("kernel") or "")
    kcfg = ""
    if os.path.exists(cfg):
        kcfg = open(cfg, encoding="utf-8", errors="replace").read()
    elif os.path.exists("/proc/config.gz"):
        rc, out = run("zcat /proc/config.gz 2>/dev/null | head -400", 20)
        kcfg = out
    if kcfg:
        want_on = ["CONFIG_BUG", "CONFIG_STACKPROTECTOR",
                   "CONFIG_STACKPROTECTOR_STRONG", "CONFIG_HARDENED_USERCOPY",
                   "CONFIG_FORTIFY_SOURCE", "CONFIG_RANDOMIZE_BASE",
                   "CONFIG_RANDOMIZE_MEMORY", "CONFIG_VMAP_STACK",
                   "CONFIG_STRICT_KERNEL_RWX", "CONFIG_STRICT_MODULE_RWX",
                   "CONFIG_SLAB_FREELIST_RANDOM", "CONFIG_SLAB_FREELIST_HARDENED",
                   "CONFIG_INIT_ON_ALLOC_DEFAULT_ON", "CONFIG_PAGE_TABLE_CHECK",
                   "CONFIG_SECCOMP", "CONFIG_SECCOMP_FILTER", "CONFIG_CFI",
                   "CONFIG_IOMMU_SUPPORT", "CONFIG_STRICT_DEVMEM",
                   "CONFIG_IO_STRICT_DEVMEM", "CONFIG_SECURITY_DMESG_RESTRICT"]
        want_off = ["CONFIG_KEXEC", "CONFIG_HIBERNATION", "CONFIG_LEGACY_PTYS",
                    "CONFIG_PROC_KCORE", "CONFIG_COMPAT_BRK",
                    "CONFIG_LDISC_AUTOLOAD", "CONFIG_MODIFY_LDT_SYSCALL",
                    "CONFIG_X86_VSYSCALL_EMULATION", "CONFIG_DEBUG_FS",
                    "CONFIG_DEVMEM", "CONFIG_DEVPORT"]
        missing_on = [c for c in want_on if (c + "=y") not in kcfg and
                      (c + "=m") not in kcfg]
        enabled_off = [c for c in want_off
                       if (c + "=y") in kcfg or (c + "=m") in kcfg]
        if missing_on:
            add_finding("low", "hardening", "Kernel build options off baseline",
                        "Compile-time protections missing from the running "
                        "kernel config.", missing_on[:12],
                        "Use a hardened kernel build (or a distro kernel that "
                        "enables these); these cannot be changed at runtime.",
                        h)
        if enabled_off:
            add_finding("low", "hardening", "Kernel build options that widen "
                        "attack surface", "These interfaces are enabled in the "
                        "running kernel config.", enabled_off[:12],
                        "Disable in the kernel config; runtime sysctls cover "
                        "some (kexec_load_disabled, no new modules).", h)
    else:
        add_finding("info", "hardening", "Kernel build config unreadable",
                    "Neither /boot/config-* nor /proc/config.gz available; "
                    "compile-time hardening not verified.", [],
                    "Check the kernel build config from the package or vendor.",
                    h)
    cmdline = _read_first("/proc/cmdline")
    if "mitigations=off" in cmdline:
        add_finding("medium", "hardening", "CPU mitigations disabled on the "
                    "kernel command line", "mitigations=off exposes "
                    "side-channel attack surface for performance.",
                    [cmdline[:160]], "Remove mitigations=off; scope any "
                    "exception to specific hosts.", h)
    vuln = []
    try:
        d = "/sys/devices/system/cpu/vulnerabilities"
        for name in sorted(os.listdir(d)):
            val = _read_first(os.path.join(d, name))
            if "Mitigation" not in val and "not affected" not in val.lower() \
                    and "Vulnerable" in val:
                vuln.append("%s: %s" % (name, val[:70]))
    except Exception:
        pass
    if vuln:
        add_finding("low", "hardening", "CPU side-channel mitigations active "
                    "but vulnerable class reported", "Classes reported "
                    "vulnerable (no mitigation in use on this build).", vuln[:10],
                    "Keep mitigations enabled; check microcode and vendor "
                    "mitigation status.", h)
    # bootloader protection
    grub_cfgs = ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"]
    found_pass = False
    readable = []
    for f in grub_cfgs:
        if not os.path.exists(f):
            continue
        try:
            txt = open(f, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        if "password_pbkdf2" in txt or "password " in txt:
            found_pass = True
        m, u, g = _stat(f)
        if m is not None and (m & 0o022 or m & 0o004):
            readable.append("%s mode %o" % (f, m))
    dgrub = _conf_pairs("/etc/default/grub")
    cryptodisk = dgrub.get("GRUB_ENABLE_CRYPTODISK", "")
    if not found_pass and not cryptodisk:
        add_finding("low", "hardening", "No bootloader password",
                    "Physical/console access can edit kernel command-line "
                    "options (single-user, mitigations, module loading).",
                    ["no grub password configured",
                     "GRUB_ENABLE_CRYPTODISK=%s" % (cryptodisk or "unset")],
                    "Set GRUB passwords (grub-mkconfig with a hashed "
                    "password), and lock single-user/emergency mode.", h)
    if readable:
        add_finding("low", "hardening", "Bootloader config group/world readable",
                    "Bootloader config exposes boot parameters and hashed "
                    "password material.", readable, "chmod 600 grub.cfg.", h)
    if found_pass:
        add_finding("info", "hardening", "Bootloader password configured",
                    "Bootloader is protected against interactive edit.", [],
                    "", h)
    sb = run("mokutil --sb-state 2>/dev/null | head -2", 15)[1]
    if sb:
        add_finding("info", "hardening", "Secure Boot state", sb, [],
                    "Secure Boot + signed modules + lockdown is the "
                    "production posture.", h)
    fe = run("systemctl show emergency.target -p ForceEmergency 2>/dev/null",
             10)[1]
    add_finding("info", "hardening", "Single-user/emergency mode",
                "ForceEmergency=%s: systemd emergency/rescue targets run as "
                "root without a password on default builds when the "
                "bootloader is unlocked — physical access is the trust "
                "boundary." % (fe.split("=")[1] if "=" in fe else "unknown"),
                [], "Lock the bootloader with a hashed password and require "
                "root authentication for emergency mode.", h)


def check_logging_audit(inv):
    h = "local"
    audit_bin = which("auditd") or which("auditctl")
    if not audit_bin:
        add_finding("medium", "logging", "Audit daemon not installed",
                    "No auditd/auditctl: privileged operations, module "
                    "loading and identity-file changes are not recorded.",
                    [], "Install auditd and load baseline rules.", h)
    else:
        st = run("auditctl -s 2>/dev/null | head -3", 15)[1]
        rules = run("auditctl -l 2>/dev/null | head -40", 20)[1]
        if not st and not rules:
            add_finding("info", "logging", "Audit status unreadable",
                        "auditctl needs root (or the daemon is stopped); "
                        "coverage inconclusive.", [],
                        "Re-run with sudo to read the loaded rule set.", h)
        else:
            nlines = len(rules.splitlines())
            immutable = "-e 2" in rules or "auditctl -s" in st
            if nlines == 0:
                add_finding("medium", "logging", "Audit daemon running with no rules",
                            "Nothing is being recorded.", [st],
                            "Load rules with augenrules --load.", h)
            elif nlines < 10:
                add_finding("low", "logging", "Thin audit rule set",
                            "%d rule lines loaded; baseline covers identity "
                            "files, privileged exec, modules, cron, ssh keys."
                            % nlines, rules.splitlines()[:6],
                            "Add rules for passwd/shadow/group/sudoers/cron/"
                            "ssh/keys/execve-by-root and end with -e 2.", h)
            watched = run("cat /etc/audit/rules.d/*.rules 2>/dev/null | "
                          "grep -hoE '/(etc|var)/[A-Za-z0-9_/.]+' | sort -u "
                          "| head -20", 20)[1]
            need = ["/etc/passwd", "/etc/shadow", "/etc/group",
                    "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config"]
            missed = [p for p in need if p not in watched]
            if watched and missed:
                add_finding("low", "logging", "Audit rules do not cover key paths",
                            "Baseline expects write-watch on identity and "
                            "config paths.", missed, "Add -w <path> -p wa -k "
                            "identity rules.", h)
            if watched and not immutable:
                add_finding("low", "logging", "Audit rules not immutable",
                            "Rules can be changed without a reboot (-e 2 "
                            "missing).", [], "End the rule set with -e 2.", h)
        lg = run("find /var/log/audit -maxdepth 1 -type f -perm -o+r 2>/dev/null "
                 "| head -5", 20)[1]
        if lg:
            add_finding("medium", "logging", "Audit logs world-readable",
                        "Audit content is readable by any local user.",
                        lg.splitlines()[:5], "chmod 640; group adm or root.",
                        h)
    journald = run("journalctl --disk-usage 2>/dev/null | head -2", 20)[1]
    storage = _conf_pairs("/etc/systemd/journald.conf")
    if journald:
        add_finding("info", "logging", "Journal storage",
                    "%s (Storage=%s, MaxRetention=%s)" % (journald,
                    storage.get("Storage", "auto"),
                    storage.get("MaxRetentionSec", "unset")), [],
                    "Keep a bounded retention and forward to a central store.",
                    h)
    if storage.get("Storage") == "volatile":
        add_finding("medium", "logging", "Journal is volatile",
                    "Logs are lost on reboot: incident evidence disappears.",
                    ["Storage=volatile"], "Use Storage=persistent.", h)
    syslog_present = which("rsyslogd") or which("syslogd")
    if not syslog_present and not journald:
        add_finding("low", "logging", "No syslog collector found",
                    "Neither rsyslog nor journald could be verified.", [],
                    "Ensure a log collector is running and forwarding.", h)
    remote = run("grep -rhoE '^\\*\\.\\*\\s+@|\\$RemoteHost|\\$Action.*ommit' "
                 "/etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null | head -3",
                 20)[1]
    if not remote:
        add_finding("info", "logging", "No central log forwarding",
                    "Logs stay on this host; an attacker with root can edit "
                    "them.", [], "Forward to a central collector (imfile/"
                    "remote syslog or journald ForwardToSyslog + collector).",
                    h)
    wl = run("find /var/log -xdev -type f -perm -o+r 2>/dev/null | head -40",
            40)[1]
    AUTH_RE = _re.compile(r"(?i)(auth|secure|syslog|sudo|mail|fail2ban|wtmp|"
                          r"journal|lastlog|audit|lastb)")
    auth_logs, other_logs = [], []
    for f in wl.splitlines():
        (auth_logs if AUTH_RE.search(f) else other_logs).append(f)
    vendor_logs = [f for f in auth_logs if f.endswith(("lastlog", "wtmp",
                                                       "btmp", "lastlog.1"))]
    real_auth = [f for f in auth_logs if f not in vendor_logs]
    if real_auth:
        add_finding("medium", "logging", "Auth/session logs world-readable",
                    "Authentication logs readable by any local user leak "
                    "session, user and path detail.", real_auth[:10],
                    "chmod 640, group adm (CIS: 640 root:adm for logs).", h)
    if vendor_logs:
        add_finding("low", "logging", "Login-records world-readable",
                    "lastlog/wtmp/btmp are world-readable. This is the Debian "
                    "default (group utmp), but CIS wants 640 root:adm — any "
                    "local user can see who has logged in and from where.",
                    vendor_logs[:8], "Tighten to 640 root:adm if login "
                    "history must stay private.", h)
    if other_logs:
        add_finding("low", "logging", "Operational logs world-readable",
                    "Package/system logs are readable by any local user "
                    "(lower risk than auth logs, but they reveal paths, "
                    "packages and install history).", other_logs[:10],
                    "Group them to adm with 640 if you require strict log "
                    "isolation.", h)
    if not run("ls /etc/logrotate.conf /etc/logrotate.d 2>/dev/null | head -1",
               15)[1]:
        add_finding("low", "logging", "No log rotation configuration found",
                    "Logs grow unbounded unless journald retention or the "
                    "service rotates them.", [], "Add logrotate (or journald "
                    "SystemMaxUse/MaxRetentionSec).", h)
    # file integrity monitoring
    fim = [b for b in ("aide", "tripwire", "osqueryd", "samhain", "fim",
                       "ossec", "wazuh", "integridity") if which(b)]
    if not fim:
        add_finding("low", "logging", "No file integrity monitoring present",
                    "Change detection for binaries/config depends on manual "
                    "review.", [], "Install AIDE (baseline db + scheduled "
                    "check) or an equivalent FIM.", h)
    else:
        db = run("ls /var/lib/aide/aide.db.gz /etc/aide.conf 2>/dev/null "
                 "| head -3", 15)[1]
        add_finding("info", "logging", "File integrity monitoring present",
                    "Found: " + ", ".join(fim) + (
                        " — baseline db present" if db else " — no baseline db "
                        "found yet"), [db] if db else [],
                        "Schedule a daily check and alert on differences.", h)
    ids = run("fail2ban-client status 2>/dev/null | head -4", 15)[1]
    if ids:
        add_finding("info", "logging", "Brute-force protection active",
                    ids, [], "Keep SSH/auth jails enabled and alert on bans.",
                    h)
    elif which("fail2ban-client"):
        add_finding("low", "logging", "fail2ban installed but not responding",
                    "The client ran but returned nothing (not running, or "
                    "needs root).", [], "Check the service and jail config.",
                    h)
    ts = run("timedatectl show 2>/dev/null | head -6", 15)[1]
    tsync = any("=" in l and ("NTPSynchronized=yes" in l or
                              "RuntimeDontActivate" in l) for l in ts.splitlines())
    if "NTPSynchronized=yes" in ts:
        add_finding("info", "logging", "Clock synchronised", ts.replace("\n", " "),
                    [], "", h)
    elif ts:
        add_finding("low", "logging", "Clock not synchronised",
                    "Log correlation across hosts depends on time sync.",
                    ts.splitlines()[:4], "Enable chrony/ntp/systemd-timesyncd.",
                    h)


NEEDLESS_SERVICES = ["avahi-daemon", "cups", "cups-browsed", "rpcbind",
                     "xinetd", "openbsd-inetd", "snap", "flatpak",
                     "isc-dhcp-server", "bind9", "smbd", "nmbd", "squid",
                     "snmpd", "tftpd", "speech-dispatcher", "bluetooth",
                     "ModemManager", "getty"]
LEGACY_INSTALLED = ["openbsd-inetd", "xinetd", "telnetd", "rsh-client",
                    "talk", "ftp"]


def check_services_hygiene(inv):
    h = "local"
    units = run("systemctl list-unit-files --state=enabled "
                "--type=service --no-pager 2>/dev/null | head -60", 30)[1]
    active = run("systemctl list-units --type=service --state=active "
                 "--no-pager 2>/dev/null | head -60", 30)[1]
    blob = (units + "\n" + active).lower()
    if not blob.strip():
        add_finding("info", "services", "Service list unavailable",
                    "systemctl unavailable or failed; service hygiene not "
                    "verified.", [], "Re-run where systemd is present.", h)
        return
    running = [s for s in NEEDLESS_SERVICES if s.lower() in blob]
    if running:
        add_finding("info", "services", "Services that usually have no "
                    "production role", "Present/enabled; verify each has a "
                    "documented business need (attack-surface reduction).",
                    running[:16], "Disable what is not needed: systemctl "
                    "disable --now <unit>.", h)
    failed = run("systemctl --failed --no-pager 2>/dev/null | head -10", 30)[1]
    if "loaded" in failed.lower() and "failed" in failed.lower() and \
            "0 failed" not in failed.lower():
        lines = [l for l in failed.splitlines()
                 if not l.startswith("UNIT ") and l.strip()]
        add_finding("low", "services", "Failed units present",
                    "A failed security or service unit can mean a broken "
                    "control that looks enabled.", lines[:8],
                    "Investigate each failed unit.", h)
    pkg = run("dpkg -l %s 2>/dev/null | grep '^ii' | head -6" %
              " ".join(LEGACY_INSTALLED), 25)[1]
    if not pkg:
        pkg = run("rpm -qa 2>/dev/null | grep -iE 'inetd|telnet|talk|ftp' | "
                  "head -6", 25)[1]
    if pkg:
        real = [l for l in pkg.splitlines() if "transitional" not in l.lower()]
        trans = [l for l in pkg.splitlines() if "transitional" in l.lower()]
        if real:
            add_finding("low", "services", "Legacy plaintext-protocol packages "
                        "installed", "R-shell/telnet/talk/ftp clients present; "
                        "they transmit credentials in the clear if enabled.",
                        real[:6], "Remove what is not needed; use SSH/FTPS.", h)
        if trans:
            add_finding("info", "services", "Transitional legacy packages",
                        "Only dummy/transitional packages were found (no "
                        "actual daemon).", trans[:4],
                        "Remove the transitional packages to keep the package "
                        "list clean.", h)
    # daemons running as root (least privilege)
    root_daemons = []
    for name in ("nginx", "apache2", "httpd", "redis-server", "memcached",
                 "mongod", "postgres", "mysqld", "rabbitmq-server"):
        if name.lower() in blob:
            u = run("systemctl show -p User %s 2>/dev/null | head -1" % name,
                    15)[1]
            if u and ("User=" in u and u.split("=", 1)[1] in ("", "root")):
                root_daemons.append(name)
    if root_daemons:
        add_finding("low", "services", "Service daemons running as root",
                    "Baseline expects a low-privileged service account.",
                    root_daemons, "Run the daemon as its own user.", h)
    if not run("systemctl is-active cron cronie 2>/dev/null | head -2",
               15)[1]:
        add_finding("info", "services", "Cron daemon not running",
                    "Scheduled jobs cannot run; verify expected behaviour.",
                    [], "Enable cron/cronie if scheduled work is expected.",
                    h)


FW_TOOLS = ["ufw", "nft", "iptables", "firewall-cmd"]


def check_firewall(inv):
    h = "local"
    seen = []
    active = False
    default_deny = False
    if which("ufw"):
        st = run("ufw status verbose 2>/dev/null | head -6", 20)[1]
        if st:
            seen.append("ufw: " + " | ".join(st.splitlines()[:4]))
            active = "Status: active" in st
            default_deny = "Default: deny" in st
    if which("nft"):
        rules = run("nft list ruleset 2>/dev/null | head -30", 20)[1]
        if rules:
            seen.append("nft ruleset (%d lines)" % len(rules.splitlines()))
            active = True
            default_deny = ("policy drop" in rules.lower() or
                            "policy accept" not in rules.lower())
    if which("iptables"):
        rules = run("iptables -S 2>/dev/null | head -30", 20)[1]
        if rules:
            seen.append("iptables (%d lines)" % len(rules.splitlines()))
            active = True
            default_deny = "-P INPUT DROP" in rules or "-A INPUT -j REJECT" in rules
    if which("firewall-cmd"):
        fz = run("firewall-cmd --state 2>/dev/null; firewall-cmd --get-default-zone "
                 "2>/dev/null", 20)[1]
        if fz and "running" in fz:
            seen.append("firewalld: " + fz.replace("\n", " "))
            active = True
            default_deny = True
    if not seen:
        add_finding("medium", "network", "No host firewall utility found",
                    "Nothing enforces a default-deny inbound policy on this "
                    "host.", [], "Add a host firewall (nftables/ufw/firewalld) "
                    "with default deny and explicit allows.", h)
    elif not active:
        add_finding("medium", "network", "Host firewall present but inactive",
                    seen[0], [], "Enable the firewall before relying on it.",
                    h)
    else:
        add_finding("info" if default_deny else "low", "network",
                    "Host firewall state", seen[0] if default_deny else
                    (seen[0] + " — default policy is not deny"), [],
                    "Document the default-deny policy and each allow rule.",
                    h)
    broad = run("iptables -S 2>/dev/null | grep -E 'ACCEPT.*0.0.0.0/0' | "
                "grep -v 'dport' | head -5", 20)[1]
    if broad:
        add_finding("low", "network", "Firewall accepts traffic from anywhere",
                    "Rules allow all sources without a destination-port "
                    "restriction.", broad.splitlines()[:5],
                    "Restrict to the addresses that need access.", h)


SECRET_FILE_PATTERNS = [r"(?i)password\s*[=:]\s*\S", r"(?i)secret[_-]?key",
                        r"(?i)api[_-]?key", r"(?i)token", r"(?i)BEGIN (RSA|EC|OPENSSH) PRIVATE KEY",
                        r"(?i)aws_secret_access_key", r"(?i)postgresql://[^\s]*:"]
SECRET_DIRS = ["/etc", "/srv", "/opt", "/var/www", "/root"]


# ---------------------------------------------------------------------------
# Shell environment, PATH and patch-automation checks (CIS-style).
# ---------------------------------------------------------------------------
SYSTEM_PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin",
                    "/usr/bin", "/sbin", "/bin")
SENSITIVE_DOTFILES = (".netrc", ".pgpass", ".my.cnf", ".npmrc",
                      ".git-credentials", ".env", ".secret", "credentials",
                      ".aws-credentials", ".docker/config.json")


def check_shell_env(inv):
    h = "local"
    # Standard system PATH directories (CIS: no group/other write). The
    # current-user PATH view is covered in check_core_file_perms.
    risky, seen = [], set()
    for d in SYSTEM_PATH_DIRS:
        m, u, g = _stat(d)
        if m is None or d in seen:
            continue
        seen.add(d)
        if m & 0o022:
            risky.append("%s mode %o" % (d, m))
    if risky:
        add_finding("low", "policy", "System PATH directory writable by others",
                    "A group/other-writable system PATH directory lets any "
                    "local user plant an executable that other users (and root) "
                    "run by name.", risky[:10],
                    "chmod 755 and keep root ownership; use absolute paths in "
                    "cron jobs and scripts.", h)

    tm = []
    for f in ["/etc/profile"] + sorted(_glob.glob("/etc/profile.d/*.sh")):
        try:
            txt = open(f, encoding="utf-8", errors="replace").read(4000)
        except Exception:
            continue
        m = _re.search(r"^\s*(?:export\s+)?TMOUT\s*=\s*(\d+)", txt, _re.M)
        if m:
            tm.append("%s: TMOUT=%s" % (f, m.group(1)))
    if not tm:
        add_finding("info", "policy", "No shell idle timeout (TMOUT)",
                    "Interactive shells never time out. CIS expects an "
                    "auto-logout for unattended sessions; skip this if "
                    "long-running admin shells are intended.",
                    ["no TMOUT in /etc/profile or /etc/profile.d/*.sh"],
                    "export TMOUT=300 in /etc/profile.d if unattended "
                    "sessions should close.", h)
    elif any(int(x.split("TMOUT=")[1]) == 0 for x in tm):
        add_finding("low", "policy", "TMOUT set to 0",
                    "TMOUT is present but 0, which disables the idle timeout.",
                    tm[:6], "Set a non-zero TMOUT or remove the line.", h)

    bad_write, bad_read = [], []
    for parts in inv["users"]:
        home, uid = parts[5], parts[2]
        if not home.startswith("/") or not uid.isdigit():
            continue
        if int(uid) < 1000 and int(uid) != 0:
            continue
        m, u, g = _stat(home)
        if m is not None and m & 0o022:
            bad_write.append("%s mode %o" % (home, m))
        for name in SENSITIVE_DOTFILES:
            f = os.path.join(home, name)
            m2, u2, g2 = _stat(f)
            if m2 is not None and m2 & 0o004:
                bad_read.append("%s mode %o" % (f, m2))
    if bad_write:
        add_finding("low", "policy", "Home directories writable by others",
                    "Group/other write on a home directory lets another user "
                    "create or replace files there, including shell rc files.",
                    bad_write[:10], "chmod 750 (or 700) home directories.", h)
    if bad_read:
        add_finding("medium", "policy", "Credential dotfiles readable by "
                    "others", "These files hold stored credentials and are "
                    "readable by any local user.", bad_read[:12],
                    "chmod 600; keep them in the owner's home only.", h)
    m, u, g = _stat("/root")
    if m is not None and m & 0o077:
        add_finding("low", "policy", "Root home directory permissions",
                    "/root is mode %o; CIS baseline is 700 so other users "
                    "cannot read shell history, keys or config." % m,
                    ["/root mode %o" % m], "chmod 700 /root.", h)
    lim = ""
    for f in ("/etc/security/limits.conf",):
        try:
            lim = open(f, encoding="utf-8", errors="replace").read(4000)
        except Exception:
            continue
    if not _re.search(r"^\s*\*\s+hard\s+core\s+(0|[1-9])", lim, _re.M):
        add_finding("info", "policy", "No core-dump limit set",
                    "limits.conf has no hard core limit, so interactive users "
                    "can write core dumps (which can contain secrets) to "
                    "world-writable locations.", ["no '* hard core' entry"],
                    "Set '* hard core 0' (or a small limit) if core dumps are "
                    "not needed.", h)
    dm = run("systemctl show --property=UMask systemd 2>/dev/null", 15)[1]
    if dm:
        try:
            dv = int(dm.strip(), 8)
        except ValueError:
            dv = 0
        if dv & 0o007:
            add_finding("info", "policy", "systemd daemon umask",
                        "systemd UMask=%s: files created by services are "
                        "readable by other users. CIS wants 077 for daemons."
                        % dm.strip(), [dm.strip()],
                        "Set UMask=0077 in systemd (or per-unit UMask) if "
                        "service files must stay private.", h)


def check_patch_automation(inv):
    """Is security patching automated? (Read-only state check.)"""
    h = "local"
    dist = (inv.get("ID") or "").lower()
    if dist in ("debian", "ubuntu"):
        inst = run("dpkg -l unattended-upgrades 2>/dev/null | tail -1", 15)[1]
        flags = {}
        for f in sorted(_glob.glob("/etc/apt/apt.conf.d/*")):
            try:
                txt = open(f, encoding="utf-8", errors="replace").read(4000)
            except Exception:
                continue
            # apt config lines are:  KEY "VALUE";
            for m in _re.finditer(r'^\s*(APT::Periodic::[A-Za-z-]+)\s+"([^"]*)"',
                                  txt, _re.M):
                flags[m.group(1)] = m.group(2)
        timer = run("systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null",
                    15)[1]
        if not inst.startswith("ii"):
            add_finding("info", "patching", "Automatic security updates not "
                        "installed", "No unattended-upgrades package; patching "
                        "depends on manual apt upgrade runs. On a server, CIS "
                        "expects automated security updates.",
                        ["package not installed",
                         "distro default on Ubuntu installs it"],
                        "Install unattended-upgrades (or document the manual "
                        "patch window).", h)
        elif flags.get("APT::Periodic::Unattended-Upgrade", "0") == "0" and \
                "enabled" not in timer:
            add_finding("low", "patching", "Automatic security updates "
                        "disabled", "unattended-upgrades is installed but the "
                        "periodic flag is off and the apt-daily-upgrade timer "
                        "is not enabled, so patching depends on manual runs.",
                        ["Unattended-Upgrade=%s" %
                         flags.get("APT::Periodic::Unattended-Upgrade", "not set"),
                         "timer: %s" % (timer or "unset")],
                        "Set APT::Periodic::Unattended-Upgrade 1 and enable "
                        "apt-daily-upgrade.timer.", h)
        else:
            add_finding("info", "patching", "Automatic security updates active",
                        "Periodic flags are on (verify the timer actually runs "
                        "and that reboots are handled).",
                        [", ".join("%s=%s" % (k.replace("APT::Periodic::", ""), v)
                                   for k, v in sorted(flags.items())),
                         "timer: %s" % (timer or "unset")],
                        "Confirm the maintenance window and reboot policy.", h)
    elif dist in ("rhel", "centos", "fedora", "rocky", "almalinux"):
        st = run("dnf -q -C info dnf-automatic 2>/dev/null | head -3", 20)[1]
        tm = run("systemctl is-enabled dnf-automatic.timer 2>/dev/null", 15)[1]
        if st:
            add_finding("info", "patching", "Patch automation state",
                        "dnf-automatic %s; timer %s." %
                        ("installed" if "Installed" in st else "not installed",
                         tm or "unset"), [st.replace("\n", " ")[:120]],
                        "Enable dnf-automatic.timer (or document the manual "
                        "patch window).", h)
        else:
            add_finding("info", "patching", "Patch automation state",
                        "No dnf-automatic/yum-cron detected; patching is "
                        "manual.", [], "Enable dnf-automatic for servers.", h)
    else:
        add_finding("info", "patching", "Patch automation not determined",
                    "Package manager not recognised, so automation could not "
                    "be checked.", [], "Verify the distribution's update "
                    "automation manually.", h)



def check_app_configs(inv):
    """Service-specific configuration checks for common self-hosted apps."""
    h = "local"
    # CUPS: network administration tier and web interface posture
    c = ""
    for f in ("/etc/cups/cupsd.conf",):
        try:
            c = open(f, encoding="utf-8", errors="replace").read(8000)
        except Exception:
            continue
    if c:
        rr = _re.search(r"^\s*RemoteRoot\s+(\S+)", c, _re.M)
        if rr and rr.group(1).lower() != "off":
            add_finding("low", "services", "CUPS RemoteRoot enabled",
                        "RemoteRoot=%s: network clients are granted the "
                        "administrator tier, so a remote user can change "
                        "printer/security settings." % rr.group(1),
                        [rr.group(0)],
                        "Set RemoteRoot off and restrict <Location /admin> to "
                        "localhost or a named group.", h)
        listen = [l.strip() for l in c.splitlines() if l.strip().startswith("Listen")]
        if any("*" in l for l in listen):
            add_finding("low", "services", "CUPS listens on all interfaces",
                        "CUPS accepts connections on every interface; the web "
                        "interface is reachable from the network.", listen[:4],
                        "Bind to localhost (Listen localhost:631) or firewall "
                        "631.", h)
        loc = _re.search(r"<Location\s+/?\s*>\s*(.*?)</Location>", c, _re.S)
        if loc and not _re.search(r"Require\s+(group|user)", loc.group(1), _re.I):
            add_finding("info", "services", "CUPS web interface open for browsing",
                        "The root Location has no Require directive (Browsing "
                        "on). Printing by any network client is possible.",
                        [loc.group(1).strip()[:120] or "(empty)",
                         "Browsing: %s" % (_re.search(r"^\s*Browsing\s+(\S+)", c, _re.M).group(1)
                          if _re.search(r"^\s*Browsing\s+(\S+)", c, _re.M) else "default")],
                        "Set Browsing Off unless queue browsing is required.", h)

    # PostgreSQL: pg_hba auth methods and listen scope
    pg = None
    for f in sorted(_glob.glob("/etc/postgresql/*/main/pg_hba.conf")) + \
            ["/var/lib/postgresql/data/pg_hba.conf"]:
        try:
            pg = open(f, encoding="utf-8", errors="replace").read(8000)
        except Exception:
            continue
        break
    if pg:
        methods = {}
        for line in pg.splitlines():
            if line.strip().startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 4 and parts[0] in ("local", "host", "hostssl",
                                                "hostnossl"):
                methods.setdefault(parts[3].lower(), []).append(line.strip())
        if "trust" in methods:
            add_finding("medium" if _re.search(r"host.*\s(all|0\.0\.0\.0/0|::/0)",
                                               " ".join(methods["trust"]), _re.I)
                        else "low", "services", "PostgreSQL pg_hba allows trust auth",
                        "trust means no password is required for those "
                        "connections: any client matching the rule authenticates "
                        "as the OS user.", methods["trust"][:6],
                        "Use scram-sha-256 (or md5) in pg_hba; scope the "
                        "database/user/address columns.", h)
        weak = [l for m, ls in methods.items() if m in ("password", "pam", "ras")
                for l in ls]
        if weak:
            add_finding("low", "services", "PostgreSQL pg_hba uses a deprecated "
                        "auth method", "`password` sends the password in the "
                        "clear on non-TLS connections; scram-sha-256 is the "
                        "current standard.", weak[:6],
                        "Switch those rules to scram-sha-256.", h)
        if "peer" in methods and "local" in [l.split()[0] for l in methods["peer"]]:
            add_finding("info", "services", "PostgreSQL local peer auth",
                        "Local connections authenticate by OS user match. This "
                        "is normal, but it means any local user in a mapped "
                        "group can reach the database as that user.",
                        [l for l in methods["peer"]][:5],
                        "Confirm each peer mapping is intended.", h)
        conf = None
        for f in sorted(_glob.glob("/etc/postgresql/*/main/postgresql.conf")):
            try:
                conf = open(f, encoding="utf-8", errors="replace").read(8000)
            except Exception:
                continue
            break
        if conf:
            la = _re.search(r"^\s*listen_addresses\s*=\s*'([^']*)'", conf, _re.M)
            if la and la.group(1) in ("*", "0.0.0.0"):
                add_finding("low", "services", "PostgreSQL listens on all interfaces",
                            "listen_addresses='*': the database is reachable "
                            "from the network; pg_hba rules become the only "
                            "control.", ["listen_addresses = %s" % la.group(1)],
                            "Bind to loopback or a specific address and rely on "
                            "pg_hba for the rest.", h)

    # MySQL/MariaDB: file-based posture only
    my = ""
    for f in ("/etc/mysql/my.cnf", "/etc/mysql/mysql.conf.d/mysqld.cnf",
              "/etc/mysql/mariadb.conf.d/50-server.cnf"):
        try:
            my += open(f, encoding="utf-8", errors="replace").read(4000)
        except Exception:
            continue
    if my:
        if _re.search(r"^\s*local[-_]infile\s*=\s*(1|on|ON)", my, _re.M):
            add_finding("low", "services", "MySQL local_infile enabled",
                        "local_infile lets any authenticated client read files "
                        "the server process can read (data exfiltration and, "
                        "historically, part of privilege-escalation chains).",
                        ["local_infile=1"], "Set local_infile=OFF.", h)
        if _re.search(r"^\s*(skip-networking|bind-address)\s*=\s*(0\.0\.0\.0|\*)",
                      my, _re.M):
            add_finding("info", "services", "MySQL bound to all interfaces",
                        "The server accepts network connections from any "
                        "interface; account host restrictions and the firewall "
                        "are the only controls.",
                        [l.strip() for l in my.splitlines()
                         if l.strip().startswith(("skip-networking", "bind-address"))][:4],
                        "Bind to loopback unless remote clients are required.", h)
        if _re.search(r"^\s*(ssl)\s*=\s*(0|off|false)", my, _re.M):
            add_finding("low", "services", "MySQL TLS disabled",
                        "ssl is off, so client connections (including "
                        "passwords) travel unencrypted.", ["ssl=off"],
                        "Enable TLS for client connections.", h)



def check_secrets_files(inv):
    h = "local"
    hits = []
    roots = SECRET_DIRS + (["/home/" + p[0] for p in inv["users"]
                            if p[2] and int(p[2]) >= 1000])
    for d in roots[:10]:
        out = run("find %s -maxdepth 3 -type f \\( -name '.env' -o "
                  "-name 'credentials*' -o -name '.pgpass' -o -name "
                  "'.my.cnf' -o -name '.npmrc' -o -name '.git-credentials' "
                  "-o -name '*.pth' \\) 2>/dev/null | head -8" % d, 30)[1]
        for f in out.splitlines():
            try:
                data = open(f, "rb").read(8192).decode("utf-8", "replace")
            except Exception:
                continue
            n = sum(1 for pat in SECRET_FILE_PATTERNS if _re.search(pat, data))
            if not n:
                continue
            m, u, g = _stat(f)
            if m is not None and m & 0o037:
                hits.append("%s mode %o (%d credential-looking entries)" %
                            (f, m, n))
    if hits:
        add_finding("medium", "secrets", "Credential files readable by others",
                    "Files containing credential material are group/world "
                    "readable. Values are not shown.", hits[:12],
                    "chmod 600, restrict ownership, and rotate anything that "
                    "has been exposed.", h)
    if inv["is_root"]:
        world = run("find /etc -xdev -maxdepth 3 -type f -perm -o+r -name "
                    "'*.conf' 2>/dev/null | head -6", 30)[1]
        conf_secret = []
        for f in world.splitlines():
            try:
                data = open(f, "rb").read(4096).decode("utf-8", "replace")
            except Exception:
                continue
            if any(_re.search(p, data) for p in SECRET_FILE_PATTERNS[:3]):
                conf_secret.append(f)
        if conf_secret:
            add_finding("low", "secrets", "World-readable config files "
                        "containing credentials", "Config files with "
                        "credential lines are readable by every local user.",
                        conf_secret[:8], "chmod 640; move secrets to a store.",
                        h)
    # ssh client defaults
    sc = run("grep -rniE 'stricthostkeychecking\\s+no' /etc/ssh/ssh_config "
             "/etc/ssh/ssh_config.d/ 2>/dev/null | head -3", 20)[1]
    if sc:
        add_finding("low", "ssh", "SSH client host key checking disabled",
                    "Host key verification is off: MITM is possible for "
                    "outbound SSH.", sc.splitlines()[:3],
                    "Restore StrictHostKeyChecking (deny/ask).", h)


DANGER_MOUNTS = ("/", "/etc", "/sys", "/proc", "/dev", "/root",
                 "/var/run/docker.sock", "/run/docker.sock",
                 "/var/lib/docker", "/boot", "/home", "/run/secrets")
ENV_SECRET_RE = _re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|"
                            r"access[_-]?key|private[_-]?key)=")


def check_containers(inv):
    h = "local"
    sock = "/var/run/docker.sock"
    if os.path.exists(sock):
        try:
            st = os.stat(sock)
            ww = bool(st.st_mode & 0o002)
        except Exception:
            ww = False
        usable = os.access(sock, os.W_OK)
        if ww:
            add_finding("high", "containers", "Docker socket world-writable",
                        sock, [], "Restrict docker.sock to the docker "
                        "group; never expose it via a share/host mount.", h)
        if usable:
            add_finding("medium", "containers",
                        "Docker daemon socket usable by this user",
                        "Full daemon control = root-equivalent access.",
                        [sock],
                        "Limit docker group membership; audit members.", h)
    if which("docker"):
        rc, out = run("docker ps -aq 2>/dev/null | head -40", 25)
        ids = out.splitlines()
        if ids:
            rc2, o2 = run("docker inspect " + " ".join(ids) + " 2>/dev/null",
                          40)
            try:
                data = json.loads(o2)
            except Exception:
                data = []
            issues = []
            for c in data:
                hc = c.get("HostConfig") or {}
                cfg = c.get("Config") or {}
                name = (c.get("Name") or "?").lstrip("/")
                state = "running" if (c.get("State") or {}).get("Running") \
                        else "stopped"
                flags = []
                if hc.get("Privileged"):
                    flags.append("privileged")
                for mk, label in (("NetworkMode", "host network"),
                                  ("PidMode", "host PID"),
                                  ("IpcMode", "host IPC")):
                    if hc.get(mk) == "host":
                        flags.append(label)
                for m in (c.get("Mounts") or []):
                    src = m.get("Source") or ""
                    if src in DANGER_MOUNTS or src.endswith("docker.sock"):
                        flags.append("host mount %s" % src)
                if hc.get("CapAdd"):
                    flags.append("capabilities %s" % ",".join(hc["CapAdd"]))
                if not hc.get("NoNewPrivileges"):
                    flags.append("no-new-privileges off")
                if not hc.get("ReadonlyRootfs"):
                    flags.append("writable root fs")
                if not hc.get("Memory"):
                    flags.append("no memory limit")
                if (cfg.get("User") or "") in ("", "root", "0"):
                    flags.append("runs as root")
                img = cfg.get("Image") or ""
                if img.endswith(":latest") or ":" not in img:
                    flags.append("unpinned image")
                if (hc.get("LogConfig") or {}).get("Type") == "none":
                    flags.append("container logging disabled")
                for e in (cfg.get("Env") or []):
                    if ENV_SECRET_RE.search(e) and "=" in e:
                        flags.append("secret in container env (%s)" %
                                     e.split("=", 1)[0])
                        break
                for pb, lst in (hc.get("PortBindings") or {}).items():
                    for b in (lst or []):
                        hp = b.get("HostPort")
                        if hp and str(hp).isdigit() and int(hp) < 1024:
                            flags.append("published to privileged host port "
                                         "%s" % hp)
                if flags:
                    issues.append("%s [%s]: %s" % (name, state,
                                                   ", ".join(flags)))
            if issues:
                add_finding("medium", "containers",
                            "Container runtime posture issues",
                            "%d container(s) with production-hardening gaps "
                            "(CIS Docker baseline)." % len(issues),
                            issues[:20],
                            "Avoid privileged/host mounts, pin images, add "
                            "no-new-privileges, read-only root fs, memory "
                            "limits, and a non-root user.", h)
            dinfo = run("docker info --format '{{json .}}' 2>/dev/null", 25)[1]
            try:
                di = json.loads(dinfo)
            except Exception:
                di = {}
            sec = di.get("SecurityOptions") or []
            notes = []
            if not any("apparmor" in s.lower() or "selinux" in s.lower()
                       for s in sec):
                notes.append("no MAC profile in daemon security options")
            if not any("seccomp" in s.lower() for s in sec):
                notes.append("no seccomp profile")
            if not di.get("LiveRestoreEnabled"):
                notes.append("live-restore off")
            if di.get("Debug"):
                notes.append("daemon debug logging on")
            if notes:
                add_finding("low", "containers", "Docker daemon configuration",
                            "Daemon-level baseline gaps.", notes,
                            "Run dockerd with explicit auth, enable "
                            "live-restore, keep apparmor+seccomp on.", h)
    kube_files = [p for p in ("/etc/kubernetes", "/var/lib/kubelet",
                              "/etc/kubernetes/pki") if os.path.exists(p)]
    if kube_files:
        add_finding("info", "containers", "Kubernetes components present",
                    "Kube/cluster files found on this host; cluster hardening "
                    "review recommended (CIS Kubernetes benchmark).",
                    kube_files, "Run a k8s-specific benchmark (kube-bench) "
                    "for depth.", h)
    kcfgp = "/var/lib/kubelet/config.yaml"
    if os.path.exists(kcfgp):
        try:
            txt = open(kcfgp, encoding="utf-8", errors="replace").read()
        except Exception:
            txt = ""
        kcfg = {}
        for line in txt.splitlines():
            k, _, v = line.partition(":")
            kcfg[k.strip()] = v.strip()
        bad = []
        if kcfg.get("anonymous-auth", "false").lower() in ("true", "yes"):
            bad.append("anonymous-auth: true")
        if kcfg.get("authorization-mode", "").lower() == "alwaysallow":
            bad.append("authorization-mode: AlwaysAllow")
        if kcfg.get("read-only-port", "0") not in ("0", ""):
            bad.append("read-only-port: %s (must be 0)" % kcfg["read-only-port"])
        if not kcfg.get("client-ca-file"):
            bad.append("client-ca-file not set")
        if kcfg.get("protect-kernel-defaults", "false").lower() != "true":
            bad.append("protect-kernel-defaults not true")
        if kcfg.get("streaming-connection-idle-timeout", "0") in ("0", ""):
            bad.append("streaming-connection-idle-timeout not set")
        if bad:
            add_finding("medium", "containers", "Kubelet configuration gaps",
                        "CIS Kubernetes baseline expects authenticated, "
                        "authorised, no read-only port on the kubelet.", bad,
                        "Set anonymous-auth false, authorization-mode Node,"
                        "RBAC, read-only-port 0, client-ca-file, "
                        "protect-kernel-defaults true.", h)
    for p in ("/etc/kubernetes/pki", "/etc/kubernetes", "/var/lib/kubelet"):
        m, u, g = _stat(p)
        if m is not None and m & 0o037:
            add_finding("low", "containers", "Kubernetes PKI/state readable "
                        "by others", "%s mode %o" % (p, m), [],
                        "chmod 700/600; certs and keys root-only.", h)


def check_listening(inv):
    """Parse ss output -> (probe_hosts, port, bind, proto, proc) tuples."""
    targets = []
    seen = set()
    rc, out = run("ss -H -lnt 2>/dev/null")
    for line in out.splitlines():
        f = line.split()
        if len(f) < 4 or f[0] != "LISTEN":
            continue
        local = f[3]
        m = _re.match(r"^(?:\[([0-9a-fA-F:.]*)\]|[0-9a-fA-F:.]+):(\d+)$",
                      local if local.startswith("[") else local)
        if not m:
            m2 = _re.match(r"^(.*):(\d+)$", local)
            if not m2:
                continue
            bind, port = m2.group(1), int(m2.group(2))
        else:
            bind, port = m.group(1) or "0.0.0.0", int(m.group(2))
        pm = _re.search(r'users:\(\(\("([^"]+)",pid=(\d+)', line)
        proc = pm.group(1) if pm else ""
        key = (port, bind)
        if key in seen:
            continue
        seen.add(key)
        targets.append((bind, port, "tcp", proc))
    rc, out = run("ss -H -lnu 2>/dev/null")
    for line in out.splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        local = f[3]
        m2 = _re.match(r"^(.*):(\d+)$", local)
        if not m2:
            continue
        bind, port = m2.group(1), int(m2.group(2))
        pm = _re.search(r'users:\(\(\("([^"]+)",pid=(\d+)', line)
        proc = pm.group(1) if pm else ""
        key = ("udp", port, bind)
        if key in seen:
            continue
        seen.add(key)
        targets.append((bind, port, "udp", proc))
    return targets
# ---------------------------------------------------------------------------
# Read-only protocol probes (benign queries; no login attempts here — logins
# live exclusively in the gated credential module).
# ---------------------------------------------------------------------------
def _ber_len(data):
    n = len(data)
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xff]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _ber(tag, data):
    return bytes([tag]) + _ber_len(data) + data


def _ber_int(v):
    out = b""
    while True:
        out = bytes([v & 0xff]) + out
        v >>= 8
        if v == 0:
            break
    return _ber(0x02, out)


def _ber_oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    first = 40 * parts[0] + parts[1]
    out = b""
    for p in parts[2:]:
        chunk = b""
        v = p
        while True:
            b7 = v & 0x7f
            v >>= 7
            if v:
                b7 |= 0x80
            chunk = bytes([b7]) + chunk
            if not v:
                break
        out += chunk
    return _ber(0x06, bytes([first]) + out)


def snmp_get(host, community="public", timeout=3):
    """SNMPv2c GET for sysDescr.0 (a read query). True = answered."""
    varbind = _ber(0x30, _ber_oid("1.3.6.1.2.1.1.1.0") + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber_int(1) + _ber(0x02, b"\x00") +
               _ber(0x02, b"\x00") + varbind)
    msg = _ber(0x30, _ber(0x02, b"\x01\x01") +
               _ber(0x04, community.encode()) + pdu)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(msg, (host, 161))
        data, _ = s.recvfrom(512)
        s.close()
        return bool(data) and data.startswith(b"\x30") and b"\xa2" in data
    except Exception:
        return False


def redis_probe(host, port, timeout):
    try:
        s = tcp_connect(host, port, timeout)
        if not s:
            return None
        s.sendall(b"PING\r\n")
        data = recv_n(s, 128, 2)
        s.close()
        if b"+PONG" in data:
            return "none"
        if b"NOAUTH" in data or b"ERR" in data:
            return "auth"
        return None
    except Exception:
        return None


def memcached_probe(host, port, timeout):
    try:
        s = tcp_connect(host, port, timeout)
        if not s:
            return None
        s.sendall(b"stats\r\n")
        data = recv_n(s, 256, 2)
        s.close()
        if b"STAT" in data or b"END" in data:
            return "none"
        return None
    except Exception:
        return None


def pg_probe(host, port, timeout):
    """PostgreSQL: SSLRequest then startup packet for user 'postgres'.
    Detects TRUST auth (no password required) vs password auth."""
    try:
        s = tcp_connect(host, port, timeout)
        if not s:
            return None
        s.sendall(struct.pack("!II", 8, 80877103))
        r = recv_n(s, 1, 3)
        if not r:
            s.close()
            return None
        params = b"user\x00postgres\x00"
        body = struct.pack("!I", 196608) + params + b"\x00"
        s.sendall(struct.pack("!I", 4 + len(body)) + body)
        b1 = recv_n(s, 1, 3)
        code = b""
        if b1 == b"R":
            code = recv_n(s, 4, 3)
        s.close()
        if b1 == b"R" and len(code) == 4:
            t = struct.unpack("!I", code)[0]
            if t == 0:
                return "trust"
            if t in (3, 5, 10, 11, 12):
                return "password"
        return None
    except Exception:
        return None


def vnc_probe(host, port, timeout):
    """Detect VNC servers that offer Authentication type None."""
    try:
        s = tcp_connect(host, port, timeout)
        if not s:
            return None
        banner = recv_n(s, 12, 3)
        if not banner.startswith(b"RFB "):
            s.close()
            return None
        s.sendall(banner[:12])
        try:
            major = int(banner[5:8])
            minor = int(banner[9:11])
        except Exception:
            minor = 3
        if minor >= 7:
            n = recv_n(s, 1, 3)
            if not n:
                s.close()
                return None
            types = recv_n(s, n[0], 3)
            none_offer = b"\x01" in types
            if none_offer and minor >= 8:
                s.sendall(b"\x01")
                res = recv_n(s, 16, 3)
                if res and res[0] in (0, 1):
                    s.close()
                    return "none"
            if none_offer:
                s.close()
                return "none"
        else:
            t = recv_n(s, 4, 3)
            if len(t) == 4 and struct.unpack(">I", t)[0] in (33, 100):
                s.close()
                return "none"
        s.close()
        return "auth"
    except Exception:
        return None


def mongo_probe(host, port, timeout):
    """Mongo auth state via client binary if present (read-only command)."""
    for cli in ("mongosh", "mongo"):
        if not which(cli):
            continue
        rc, out = run("%s --host %s:%d --quiet --eval "
                      "'db.adminCommand({listDatabases:1}).databases.length'"
                      " 2>/dev/null" % (cli, host, port), 15)
        if rc == 0 and out.strip().isdigit():
            return "none"
        return "auth"
    return None


def _decode_len(data):
    if not data:
        return None, 0
    b0 = data[0]
    if b0 < 0x80:
        return b0, 1
    n = b0 & 0x7f
    if n == 0 or len(data) < 1 + n:
        return None, 0
    v = 0
    for i in range(n):
        v = (v << 8) | data[1 + i]
    return v, 1 + n


def _ber_read(data):
    """Return (tag, value, remainder)."""
    if not data:
        return None, b"", b""
    tag = data[0]
    ln, used = _decode_len(data[1:])
    if ln is None or len(data) < 1 + used + ln:
        return tag, data[1 + (used or 0):], b""
    val = data[1 + used:1 + used + ln]
    return tag, val, data[1 + used + ln:]


def udp_probe(host, port, data, timeout=None, read=4096, rounds=1):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    try:
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(t)
        s.sendto(data, (host, port))
        got = s.recvfrom(read)[0]
        for _ in range(rounds - 1):
            try:
                got += s.recvfrom(read)[0]
            except Exception:
                break
        s.close()
        return got
    except Exception:
        return None


def dns_probe(host, port, name, qtype, rd=False, tcp=False, timeout=None):
    """Minimal DNS query. qtype: 1=A, 2=NS, 6=SOA. Returns header counters."""
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")
                     if p) + b"\x00"
    flags = 0x0100 if rd else 0x0000
    msg = (struct.pack(">HHHHHH", 0xC0DE, flags, 1, 0, 0, 0) + qname +
           struct.pack(">HH", qtype, 1))
    if tcp:
        s = tcp_connect(host, port, t)
        if not s:
            return None
        try:
            s.sendall(struct.pack(">H", len(msg)) + msg)
            s.settimeout(max(t, 4.0))
            r = s.recv(4096)
            if r and len(r) > 2:
                r = r[2:]
        finally:
            s.close()
    else:
        r = udp_probe(host, port, msg, t)
    if not r or len(r) < 12:
        return None
    fl, an, ns, ar = struct.unpack(">HHHH", r[2:10])
    # Header flag bits: QR 0x8000, AA 0x0400, TC 0x0200, RD 0x0100, RA 0x0080.
    # A server that ANSWERS recursion sets RA, which is what the finding needs.
    return {"flags": fl, "rd": bool(fl & 0x0100), "ra": bool(fl & 0x0080),
            "aa": bool(fl & 0x0400), "tc": bool(fl & 0x0200),
            "an": an, "ns": ns, "ar": ar, "rcode": fl & 0x000F,
            "len": len(r)}


def axfr_probe(host, port, timeout=None):
    """SOA query over TCP. A real AXFR streams more than the queried record:
    count records across the whole response stream, not just the first reply."""
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    qname = b"\x00"                      # root zone
    msg = (struct.pack(">HHHHHH", 0xC0DE, 0x0100, 1, 0, 0, 0) + qname +
           struct.pack(">HH", 6, 1))
    s = tcp_connect(host, port, t)
    if not s:
        return None
    msgs = []
    try:
        s.sendall(struct.pack(">H", len(msg)) + msg)
        s.settimeout(max(t, 4.0))
        for _ in range(6):
            r = s.recv(4096)
            if not r or len(r) <= 2:
                break
            r = r[2:] if len(r) > 2 else r
            if len(r) < 12:
                continue
            an, ns, ar = struct.unpack(">HHH", r[6:12])
            msgs.append({"an": an, "ns": ns, "ar": ar, "len": len(r)})
    except Exception:
        pass
    finally:
        s.close()
    if not msgs:
        return None
    return {"messages": len(msgs), "records": sum(m["an"] + m["ns"] + m["ar"]
                                                  for m in msgs),
            "first": msgs[0]}


def ntp_control(host, port, op=3, timeout=None):
    """NTP mode-6 control query (op 3 = monlist, op 4 = readvar)."""
    pkt = bytearray(12)
    pkt[0] = (2 << 3) | 6
    pkt[2] = op
    r = udp_probe(host, port, bytes(pkt), timeout, 2048, 2)
    if not r or len(r) < 12:
        return None
    # control response: byte1 = flags (more bit), byte6 = variable count
    return {"items": r[6], "more": bool(r[1] & 0x80), "flags": r[1],
            "len": len(r)}


def _ldap_part(buf):
    """LDAPMessage is SEQUENCE { messageID, protocolOp [APPLICATION n] }.
    Return (tag, value, remainder) for the protocolOp."""
    tag, val, rest = _ber_read(buf)
    if tag == 0x30:
        _, _, rest2 = _ber_read(val)          # skip messageID
        return _ber_read(rest2)
    return tag, val, rest


def _ldap_code(val):
    """First element of a protocolOp: INTEGER (0x02) or ENUMERATED (0x0A)."""
    t, v, rest = _ber_read(val)
    code = int.from_bytes(v, "big") if t in (0x02, 0x0A) and v else None
    # LDAPResult is {resultCode, matchedDN, errorMessage}: take the LAST
    # OCTET STRING (errorMessage), not matchedDN.
    strs = []
    while rest:
        t2, v2, rest = _ber_read(rest)
        if t2 == 0x04:
            strs.append(v2.decode("utf-8", "replace"))
    return code, (strs[-1] if strs else "")


def ldap_probe(host, port, search=False, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    bind = _ber(0x30, _ber_int(1) +
                _ber(0x60, _ber_int(3) + _ber(0x04, b"") + b"\x80\x00"))
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.sendall(bind)
        s.settimeout(max(t, 4.0))
        r = s.recv(4096)
        tag, val, _ = _ldap_part(r)
        code, message = (None, "")
        if tag in (0x61, 0x65):
            code, message = _ldap_code(val)
        entries = 0
        if code == 0 and search:
            filt = b"\x87" + _ber_len(b"objectClass") + b"objectClass"
            req = _ber(0x30, _ber_int(2) + _ber(0x62, _ber_int(2) +
                         _ber(0x04, b"") + _ber_int(2) + _ber_int(0) +
                         _ber_int(0) + _ber_int(10) + _ber_int(0) + filt))
            s.sendall(req)
            got = b""
            try:
                for _ in range(4):
                    got += s.recv(8192)
                    if len(got) > 16384:
                        break
            except Exception:
                pass
            buf = got
            while buf:
                tg, vv, buf = _ldap_part(buf)
                if tg == 0x64:
                    entries += 1
                elif tg == 0x65:
                    c2, _ = _ldap_code(vv)
                    if c2 is not None:
                        code = c2
                    break
        return {"code": code, "message": message, "entries": entries}
    finally:
        s.close()


def x11_probe(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.sendall(b"\x12\x01\x00\x00\x00\x00\x00\x00")
        s.settimeout(max(t, 4.0))
        r = s.recv(256)
        if not r:
            return None
        ok = r[0] == 1
        reason = ""
        if not ok and len(r) > 3:
            n = r[1]
            reason = r[3:3 + n].decode("utf-8", "replace")
        return {"open": ok, "reason": reason}
    finally:
        s.close()


def mqtt_anon(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    cid = b"cfgscan-probe"
    vh = b"\x00\x04MQTT\x04\x02\x00\x3c"
    pkt = b"\x20" + _ber_len_len(len(vh) + len(cid)) + vh + cid
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.sendall(pkt)
        s.settimeout(max(t, 4.0))
        r = s.recv(16)
        if len(r) >= 4 and r[0] in (0x20, 0xF0):   # CONNACK / AUTH
            return {"rc": r[3]}
        return None
    finally:
        s.close()


def _ber_len_len(n):
    """Encode a length as BER length bytes (for hand-built packets)."""
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xff]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def rpc_probe(host, port, prog, ver, proc, timeout=None, proto="udp"):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    xid = struct.pack(">I", 0xC0DE)
    # ONC RPC call header: xid, rpcvers(2), program, version, procedure, why
    call = (xid + struct.pack(">I", 2) + struct.pack(">I", prog) +
            struct.pack(">I", ver) + struct.pack(">I", proc) +
            struct.pack(">I", 0))
    if proto == "udp":
        r = udp_probe(host, port, call, t, 4096)
    else:
        s = tcp_connect(host, port, t)
        if not s:
            return None
        try:
            frag = call
            s.sendall(frag)
            s.settimeout(max(t, 4.0))
            r = s.recv(4096)
        finally:
            s.close()
    if not r or len(r) < 12:
        return None
    # The accepted status is the field after the header. On UDP the reply is
    # xid, rpcvers, accepted; on TCP it is preceded by a 4-byte fragment mark.
    if r[:4] == xid:
        base = 0
    elif r[4:8] == xid:
        base = 4
    else:
        return None            # not our reply
    if len(r) < base + 12:
        return None
    status = struct.unpack(">I", r[base + 8:base + 12])[0]
    return {"accepted": status == 1, "status": status, "len": len(r),
            "fragmarked": base == 4}


def rsync_list(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 4.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.settimeout(max(t, 5.0))
        greet = s.recv(256)
        s.sendall(b"_list\n")
        out = s.recv(4096)
        s.sendall(b"quit\n")
        return {"greeting": greet.decode("utf-8", "replace").strip(),
                "modules": [m for m in out.decode("utf-8", "replace").split("\n")
                            if m.strip()][:20]}
    finally:
        s.close()


def smtp_relay(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 5.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.settimeout(max(t, 6.0))
        lines = [s.recv(512).decode("utf-8", "replace").strip()]
        for cmd in (b"EHLO cfgscan-probe.invalid\n",
                    b"MAIL FROM:<cfgscan-probe@cfgscan-probe.invalid>\n",
                    b"RCPT TO:<nobody@cfgscan-probe.invalid>\n"):
            s.sendall(cmd)
            lines.append(s.recv(512).decode("utf-8", "replace").strip())
        try:
            s.sendall(b"RSET\nQUIT\n")
        except Exception:
            pass
        return {"lines": lines}
    finally:
        s.close()


def _smb2_hdr(cmd, blen, sid=0, tid=0, status=0):
    b = bytearray(64)
    b[0:4] = b"\xfeSMB"
    struct.pack_into("<I", b, 4, 64 + blen)
    b[8:12] = b"\xfeSMB"
    struct.pack_into("<H", b, 12, 2)
    b[14] = 64
    struct.pack_into("<H", b, 16, 1)
    struct.pack_into("<I", b, 26, cmd)
    struct.pack_into("<I", b, 30, status)
    struct.pack_into("<Q", b, 34, sid)
    struct.pack_into("<Q", b, 42, tid)
    return bytes(b)


def smb_null(host, port, timeout=None):
    """SMB2 negotiate + guest session setup + IPC$ tree connect (read-only)."""
    t = timeout or (ARGS.timeout if ARGS else 4.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.settimeout(max(t, 6.0))
        # NegReq: Structure(4)=2, DialectCount(2), SecurityMode(2),
        # Reserved(2), Capabilities(4), ClientGUID(16)
        neg = (b"\x02\x00\x00\x00" + struct.pack("<H", 1) + b"\x01\x00" +
               b"\x00\x00" + struct.pack("<I", 0) + b"\x00" * 16)
        s.sendall(_smb2_hdr(0, len(neg)) + neg)
        r = s.recv(1024)
        if len(r) < 64 or r[0:4] != b"\xfeSMB":
            return {"negotiated": False}
        sid = struct.unpack("<Q", r[34:42])[0]
        sec = b"cfgscan-probe"
        # SesReq: Structure(4), Flags(1), SessionFlags(1), SecBufSize(2),
        # SecBufOffset(2) = 64 + 12
        body = (b"\x00\x00\x00\x00" + b"\x00\x00" +
                struct.pack("<H", len(sec)) + struct.pack("<H", 76) + sec)
        s.sendall(_smb2_hdr(1, len(body), sid) + body)
        r2 = s.recv(1024)
        if len(r2) < 64:
            return {"negotiated": True, "session": None}
        sstat = struct.unpack("<I", r2[30:34])[0]
        path = ("\\\\%s\\IPC$" % host).encode("utf-16-le")
        # TconReq: Structure(4), PathOffset(2)=64, PathLength(2), path
        body2 = (b"\x00\x00\x00\x00" + struct.pack("<H", 64) +
                 struct.pack("<H", len(path)) + path)
        s.sendall(_smb2_hdr(3, len(body2), sid) + body2)
        r3 = s.recv(1024)
        tstat = None
        if len(r3) >= 64:
            tstat = struct.unpack("<I", r3[30:34])[0]
        return {"negotiated": True, "session": sstat, "tree": tstat,
                "dialect": struct.unpack("<H", r[66:68])[0] if len(r) > 68
                else None}
    finally:
        s.close()


def mssql_version(host, port, timeout=None):
    """TDS prelogin handshake (version token). Read-only handshake, no auth."""
    t = timeout or (ARGS.timeout if ARGS else 4.0)
    s = tcp_connect(host, port, t)
    if not s:
        return None
    try:
        s.settimeout(max(t, 5.0))
        data = b"\x04" + b"\x1e" + b"\x00\x00\x00\x00"
        payload = b"\x00\x06" + struct.pack(">H", 4 + len(data) + 2) + data
        s.sendall(b"\x04\x0e\x00\x00\x00\x00\x00\x00" + payload)
        r = s.recv(512)
        if not r:
            return None
        txt = r.decode("utf-8", "replace")
        m = _re.search(r"Version:\s*([0-9.]+)", txt)
        if m:
            return {"version": m.group(1)}
        # binary form: type(1) length(2 BE) status(1) transaction(1), then tokens
        if len(r) < 7 or r[0] != 4:
            return None
        plen = struct.unpack(">H", r[1:3])[0]
        pkt = r[:max(7, min(plen, len(r)))]
        body = pkt[7:] if len(pkt) >= 7 else b""
        i = 0
        toks = []
        while i + 5 <= len(body):
            typ = body[i]
            off = struct.unpack(">H", body[i + 1:i + 3])[0]
            ln2 = struct.unpack(">H", body[i + 3:i + 5])[0]
            if typ == 0:
                break
            toks.append((typ, off, ln2))
            i += 5
        ver = None
        for typ, off, ln2 in toks:
            if typ == 6 and ln2 >= 4 and off < len(pkt):
                d = pkt[off:off + ln2]
                if len(d) >= 4:
                    ver = "%d.%d.%d" % (d[0], d[1], int.from_bytes(d[2:4], "big"))
        return {"version": ver}
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Protocol checks built on the read-only probes above. Network-impactful ones
# are gated by --aggressive.
# ---------------------------------------------------------------------------
def dns_checks(host, port, proto, exposed, h):
    if agg_ok("dns-recursion"):
        r = dns_probe(host, port, "example.com", 1, rd=True,
                      tcp=(proto == "tcp"))
        if r is None:
            add_finding("info", "services", "DNS recursion test inconclusive",
                        "No DNS response (UDP 53 was not reachable from the "
                        "probe).", [], "Re-run against the resolver directly.",
                        h, agg="dns-recursion")
            return
        if r.get("ra") and r.get("an"):
            add_finding(_sev_down("medium", exposed), "services",
                        "DNS server answers recursive queries",
                        "The recursion bit came back in the answer. Only this "
                        "client's view is proven, so the finding is "
                        "'answers recursion from here' — an amplification/"
                        "reflection risk only if untrusted clients are allowed "
                        "(loopback-only resolvers are not open resolvers).",
                        ["query example.com/A -> RA set (recursion "
                         "answered), %d answer record(s)" % r["an"]],
                        "Restrict recursion to authorised clients "
                        "(allow-query / view ACL) and enable RRL.", h,
                        agg="dns-recursion")
        else:
            add_finding("info", "services", "DNS recursion not allowed",
                        "Non-recursive answer only (authoritative-only "
                        "resolver).", ["flags=0x%04x an=%d" % (r["flags"],
                                                              r["an"])], "", h,
                        agg="dns-recursion")
    if agg_ok("dns-axfr"):
        r = axfr_probe(host, port)
        if r is None:
            add_finding("info", "services", "DNS AXFR test inconclusive",
                        "No TCP response on %s:%d." % (host, port), [],
                        "Re-run against the authoritative server.", h,
                        agg="dns-axfr")
            return
        if r["records"] >= 2 or r["messages"] > 1:
            add_finding(_sev_down("high", exposed), "services",
                        "DNS zone transfer (AXFR) answered",
                        "A SOA query streamed %d record(s) across %d "
                        "response message(s) — more than the queried record, "
                        "which is what a zone transfer looks like. Anonymous "
                        "transfer is possible." % (r["records"], r["messages"]),
                        ["first message: an=%d ns=%d ar=%d, total records=%d" %
                         (r["first"]["an"], r["first"]["ns"], r["first"]["ar"],
                          r["records"]),
                         "loopback target" if _is_loopback(host) else
                         "reachable from the network"],
                        "Disable anonymous AXFR; restrict transfers to "
                        "secondary nameservers by TSIG/ACL.", h,
                        agg="dns-axfr")
        else:
            add_finding("info", "services", "DNS zone transfer not possible",
                        "The SOA query returned only the queried record (%d) — "
                        "a normal answer, not a zone transfer." % r["records"],
                        ["first message: an=%d ns=%d ar=%d" %
                         (r["first"]["an"], r["first"]["ns"], r["first"]["ar"])],
                        "", h, agg="dns-axfr")


def ntp_checks(host, port, exposed, h):
    if not agg_ok("ntp-monitor"):
        return
    m = ntp_control(host, port, op=3)
    if m:
        if m["items"] > 3 or m.get("more"):
            add_finding(_sev_down("medium", exposed), "services",
                        "NTP monlist (mode 6 op 3) enabled",
                        "The monitoring query answered with %d variable(s)%s: "
                        "reveals client IPs and is the historic NTP "
                        "amplification vector (DCN-CERT-2015-03)." %
                        (m["items"], ", multi-chunk response" if m.get("more")
                         else ""),
                        ["monlist -> %d variables%s" % (m["items"],
                         " (more bit)" if m.get("more") else "")],
                        "Set restrict default noquery / noservmon "
                        "(chrony: no allow monitoring).", h, agg="ntp-monitor")
        else:
            add_finding("info", "services", "NTP mode 6 monitoring responds",
                        "Control queries answered (%d item(s)); monlist is "
                        "normally disabled on current builds." % m["items"],
                        ["mode6 op3 -> %d items" % m["items"]],
                        "Keep noquery/noservmon for internet-facing hosts.",
                        h, agg="ntp-monitor")
    r = ntp_control(host, port, op=4)
    if r:
        add_finding("info", "services", "NTP readvar answered",
                    "Mode 6 readvar returned %d variable(s): NTP control "
                    "port is open (information disclosure)." % r["items"],
                    ["readvar -> %d items" % r["items"]],
                    "Disable the NTP control port if not needed "
                    "(restrict noquery)." , h, agg="ntp-monitor")


def ldap_checks(host, port, exposed, h):
    r = ldap_probe(host, port)
    if r is None:
        return
    code = r["code"]
    if code == 0:
        add_finding(_sev_down("medium", exposed), "services",
                    "LDAP anonymous bind accepted",
                    "Anonymous (empty-DN) bind succeeded: directory "
                    "structure and, with search rights, entries are readable "
                    "by anyone.", ["bind code 0",
                                   "message: %s" % (r["message"] or "-")],
                    "OpenLDAP: disallow bind_anon / require authc. 389: "
                    "anonymous must be removed from the ACE list. "
                    "Also disallow simple bind without TLS.", h,
                    agg="ldap-anon-search")
        if agg_ok("ldap-anon-search"):
            s = ldap_probe(host, port, search=True)
            if s and s["entries"]:
                add_finding(_sev_down("high", exposed), "services",
                            "LDAP anonymous search returns entries",
                            "Anonymous search read %d object(s): group, "
                            "host and account structure is exposed." %
                            s["entries"],
                            ["search -> %d entries" % s["entries"]],
                            "Remove anonymous read rights; scope readers to "
                            "specific OUs.", h, agg="ldap-anon-search")
    elif code in (48, 49, 53):
        add_finding("info", "services", "LDAP anonymous bind refused",
                    "Result code %d (%s): anonymous access denied." %
                    (code, {"48": "inappropriate authentication",
                            "49": "invalid credentials",
                            "53": "stronger auth required"}.get(str(code), "")),
                    ["code %d" % code], "", h, agg="ldap-anon-search")


def rpc_checks(host, port, exposed, h):
    if not agg_ok("rpcinfo"):
        return
    # portmap/BIND: proc 4 = DUMP (proc 3 is GETPORT). Reply header is
    # xid + rpcvers + accepted (12 bytes), then one entry per registration.
    r = rpc_probe(host, port, 100000, 3, 4, proto="udp")
    if r is None:
        r = rpc_probe(host, port, 100000, 3, 4, proto="tcp")
    if r is None:
        return
    n = max(0, (r["len"] - 12) // 12)
    add_finding(_sev_down("low", exposed), "services",
                "rpcbind enumerates registered services",
                "rpcinfo DUMP answered: about %d program registration(s) "
                "readable by any client (reconnaissance aid; historic "
                "reflection vector)." % n,
                ["portmap DUMP accepted (%d bytes, ~%d entries)" %
                 (r["len"], n)],
                "Disable rpcbind on modern NFS (nfsd no longer needs it); "
                "firewall 111 if it must stay.", h, agg="rpcinfo")


def nfs_checks(host, port, exposed, h):
    if not agg_ok("nfs-exports"):
        return
    r = rpc_probe(host, port, 100005, 3, 3, proto="tcp")
    if r is None:
        r = rpc_probe(host, port, 100005, 3, 3, proto="udp")
    if r is None:
        return
    add_finding(_sev_down("low", exposed), "services",
                "NFS MOUNT program answers EXPORT (showmount -e)",
                "Export list query accepted: export names can be read "
                "without authentication.",
                ["MOUNT/3 EXPORT accepted (%d bytes)" % r["len"]],
                "Restrict exports to known clients and disable anonymous "
                "EXPORT queries where possible.", h, agg="nfs-exports")


def smb_checks(host, port, exposed, h):
    if not agg_ok("smb-null"):
        return
    r = smb_null(host, port)
    if not r or not r.get("negotiated"):
        return
    sess, tree = r.get("session"), r.get("tree")
    if sess == 0 and tree == 0:
        add_finding(_sev_down("high", exposed), "services",
                    "SMB null/guest session accepted (IPC$)",
                    "Anonymous session + IPC$ tree connect succeeded: share "
                    "and policy enumeration is possible without credentials.",
                    ["SMB2 dialect 0x%04x, session OK, IPC$ OK" %
                     (r.get("dialect") or 0)],
                    "Set map to guest = off / guest account disabled; "
                    "require authenticated sessions.", h, agg="smb-null")
    elif sess == 0:
        add_finding(_sev_down("medium", exposed), "services",
                    "SMB guest session established",
                    "Anonymous session setup succeeded but IPC$ tree connect "
                    "was refused (status 0x%08x)." % (tree or 0),
                    ["session OK, tree status 0x%08x" % (tree or 0)],
                    "Disable guest sessions.", h, agg="smb-null")
    else:
        add_finding("info", "services", "SMB null session refused",
                    "Session setup returned status 0x%08x (anonymous access "
                    "denied)." % (sess or 0), [], "", h, agg="smb-null")


def x11_checks(host, port, exposed, h):
    if not agg_ok("x11-probe"):
        return
    r = x11_probe(host, port)
    if r is None:
        return
    if r["open"]:
        add_finding(_sev_down("medium", exposed), "services",
                    "X11 display accepts connections without authorization",
                    "The X server accepted the connection probe: keyboard "
                    "capture and window control are possible for anyone who "
                    "can reach it.", ["X11 auth reply: accepted"],
                    "Enable X access control (xhost - / xauth) or serve X "
                    "only over an SSH tunnel.", h, agg="x11-probe")
    else:
        add_finding("info", "services", "X11 rejects unauthorized clients",
                    "Server refused the probe (%s)." % (r["reason"] or
                                                        "authorization required"),
                    ["X11 reason: %s" % (r["reason"] or "-")], "", h,
                    agg="x11-probe")


def rsync_checks(host, port, exposed, h):
    if not agg_ok("rsync-list"):
        return
    r = rsync_list(host, port)
    if r is None:
        return
    mods = r.get("modules") or []
    if mods:
        add_finding(_sev_down("medium", exposed), "services",
                    "rsync module list readable without credentials",
                    "Module names are readable before authentication "
                    "(path exposure and copy targets).",
                    ["greeting: %s" % r["greeting"][:60],
                     "modules: " + ", ".join(mods)],
                    "Require auth (rsyncd.conf: auth users + secrets file) "
                    "or hide modules with list=false.", h, agg="rsync-list")
    else:
        add_finding("info", "services", "rsync reachable, module list empty",
                    "Anonymous list produced no modules (auth required or "
                    "list disabled).", ["greeting: %s" % r["greeting"][:60]],
                    "Keep auth users + secrets file configured.", h,
                    agg="rsync-list")


def smtp_checks(host, port, exposed, h):
    if not agg_ok("smtp-relay"):
        return
    r = smtp_relay(host, port)
    if r is None:
        return
    lines = r.get("lines") or []
    rcpt = [l for l in lines if l.startswith("250") or l.startswith("251")]
    if len(rcpt) >= 3:
        add_finding(_sev_down("high", exposed), "services",
                    "SMTP open relay confirmed",
                    "MAIL FROM/RCPT TO for an external domain were accepted "
                    "without authentication: the server will relay mail for "
                    "anyone.", [l[:70] for l in lines[:5]],
                    "Require authentication and/or restrict relay to "
                    "trusted networks (smtpd_recipient_restrictions).", h,
                    agg="smtp-relay")
    else:
        add_finding("info", "services", "SMTP does not relay anonymously",
                    "RCPT TO for an external domain was rejected "
                    "(non-relaying).", [l[:70] for l in lines[:4]], "", h,
                    agg="smtp-relay")


def mssql_checks(host, port, exposed, h):
    r = mssql_version(host, port)
    if r and r.get("version"):
        add_finding(_sev_down("info", exposed), "services",
                    "MS SQL Server version disclosed",
                    "Prelogin handshake revealed version %s (version "
                    "disclosure only; no auth tested)." % r["version"],
                    ["prelogin Version: %s" % r["version"]],
                    "Disable the prelogin version field where possible; "
                    "verify least-privilege service accounts.", h)


def mssql_udp_checks(host, port, exposed, h):
    if not agg_ok("mssql-ssrp"):
        return
    r = udp_probe(host, port, b"\x01\x00\x00\x00\x00\x00", 4.0, 512)
    if not r:
        return
    txt = r.decode("utf-8", "replace")
    add_finding(_sev_down("low", exposed), "services",
                "MS SQL SSRP resolver answers",
                "UDP 1434 responds with instance info (name/version): "
                "instance enumeration is possible without credentials.",
                ["SSRP: %s" % txt[:120]],
                "Disable the SQL Browser service or firewall UDP 1434.", h,
                agg="mssql-ssrp")

def _is_loopback(host):
    return host.startswith("127.") or host in ("localhost", "::1", "[::1]")


def probe_port(host, port, bind, proto, proc, is_remote):
    """All read-only probes for one port. May append CHANNELS entries."""
    h = host if is_remote else "local"
    exposed = (bind in ("0.0.0.0", "::", "*", "") or is_remote) and \
              not _is_loopback(host)
    banner = None
    if proto == "tcp":
        banner = grab_banner(host, port)
    btext = ""
    if banner:
        btext = banner.decode("utf-8", "replace")
    low = btext.lower()

    def ex_sev(base):
        return base if exposed else "info"

    # ---- plaintext / risky listeners -------------------------------------
    if proto == "udp" and port == 161:
        if snmp_get(host):
            add_finding(ex_sev("high"), "services",
                        "SNMP responds to default community 'public'",
                        "SNMP v2c query with community 'public' answered; "
                        "default community strings leak system info and "
                        "may allow SETs.", ["UDP 161"],
                        "Change communities, disable SNMP or restrict with "
                        "firewalling; never use default communities.", h)
    if proto == "tcp" and port == 23:
        add_finding(ex_sev("medium"), "services", "Telnet listener exposed",
                    "Telnet is plaintext; credentials transit in the clear."
                    , [btext.strip()[:80] or "port 23 open"],
                    "Disable telnet; use SSH.", h)
    if proto == "tcp" and port == 445:
        if not agg_ok("smb-null"):
            add_finding(ex_sev("info"), "services", "SMB listener exposed",
                        "SMB port open; null/guest session NOT tested "
                        "(gated: --aggressive-only smb-null).", [],
                        "Verify guest access is disabled (smbclient -L "
                        "or nmap smb checks).", h)
    # ---- anonymous-access probes -----------------------------------------
    if port == 6379 and proto == "tcp":
        st = redis_probe(host, port, ARGS.timeout)
        if st == "none":
            add_finding(ex_sev("high"), "services",
                        "Redis accepts commands without authentication",
                        "PING answered with +PONG (no auth).", ["PING->+PONG"],
                        "Set requirepass/ACL, bind loopback only, enable "
                        "protected-mode.", h)
    if port == 11211 and proto == "tcp":
        st = memcached_probe(host, port, ARGS.timeout)
        if st == "none":
            add_finding(ex_sev("medium"), "services",
                        "Memcached unauthenticated (by design)",
                        "stats answered; memcached has no auth - keep it "
                        "off shared networks.", ["stats"],
                        "SASL auth or bind loopback + firewall UDP/TCP "
                        "11211.", h)
    if port == 27017:
        st = mongo_probe(host, port, ARGS.timeout)
        if st == "none":
            add_finding(ex_sev("high"), "services",
                        "MongoDB accepts queries without auth",
                        "listDatabases worked with no credentials.", [],
                        "Enable auth, bind loopback, remove default admin "
                        "absence.", h)
        elif st is None:
            add_finding(ex_sev("info"), "services",
                        "MongoDB port open (auth state unverified)",
                        "No mongo client available to verify auth; verify "
                        "manually.", [], "Verify auth is enabled "
                        "(authorization: configured).", h)
    if port == 2375 and proto == "tcp":
        r = http_req(host, port, "/version")
        if r and r[0] == 200:
            add_finding("critical", "services",
                        "Docker API (plaintext) reachable",
                        "GET /version answered on TCP 2375: full root-"
                        "equivalent daemon API with no TLS/auth.", [
                        "GET /version -> 200"],
                        "Never expose 2375; use 2376 with TLS + client "
                        "certs and firewall it.", h)
    if port == 10250:
        r = http_req(host, port, "/pods", tls=True)
        if r and r[0] == 200:
            add_finding("high", "services", "Kubelet allows anonymous /pods",
                        "GET /pods -> 200 without credentials: full pod "
                        "list incl. secrets-in-env.", [],
                        "Disable anonymous-auth on kubelet; require "
                        "webhook authn/authz.", h)
    if port == 6443:
        r = http_req(host, port, "/version", tls=True)
        if r and r[0] == 200:
            add_finding("medium", "services",
                        "API server answers /version anonymously",
                        "Anonymous access is enabled and /version is "
                        "reachable; verify RBAC scope.", [],
                        "Verify anonymous-auth and RBAC; this may be "
                        "default-safe but check.", h)
    if port == 5432 and proto == "tcp":
        st = pg_probe(host, port, ARGS.timeout)
        if st == "trust":
            add_finding("high", "services",
                        "PostgreSQL accepts TRUST auth for 'postgres'",
                        "Startup packet answered Auth OK with no password "
                        "(pg_hba trust).", ["auth type: trust"],
                        "Remove trust entries in pg_hba.conf; use "
                        "scram-sha-256.", h)
    if port == 5900 and proto == "tcp":
        st = vnc_probe(host, port, ARGS.timeout)
        if st == "none":
            add_finding(ex_sev("high"), "services",
                        "VNC offers Authentication: None",
                        "VNC server advertises None security type: no "
                        "password at all.", ["RFB handshake"],
                        "Require VNC password or prefer VNC over SSH "
                        "tunnel/other auth.", h)
    if port == 161 and proto == "tcp":
        add_finding(ex_sev("low"), "services", "SNMP over TCP 161 open",
                    "Unusual; SNMP is normally UDP.", [], "Review.", h)
    # ---- banner-driven channels & notes ----------------------------------
    if low.startswith("ssh-"):
        CHANNELS.append({"type": "ssh", "host": host, "port": port,
                         "vendor": None, "note": btext.strip()[:60]})
        if exposed:
            add_finding("info", "services", "SSH exposed remotely",
                        banner.strip()[:80], [],
                        "Ensure key-based auth + faillock (see SSH checks "
                        "for local config review).", h)
    elif low.startswith("ftp ") or (low.startswith("220 ") and
                                    not _re.search(r"esmtp|smtp|mail|postfix|"
                                                   "exchange|sendmail", low)):
        CHANNELS.append({"type": "ftp", "host": host, "port": port,
                         "vendor": None, "anon": "ftp-anon",
                         "note": "FTP banner: %s" % btext.strip()[:60]})
        if exposed:
            add_finding("medium", "services", "FTP exposed remotely",
                        btext.strip()[:80],
                        [], "FTPS/SFTP preferred; disable anonymous "
                        "upload.", h)
    elif low.startswith("amqp") or port == 5672:
        add_finding(ex_sev("info"), "services", "AMQP broker exposed",
                    btext.strip()[:80] or "AMQP port open",
                    [], "AMQP credential testing is out of the default "
                    "list scope; verify credentials manually.", h)
    elif port == 15672:
        r = http_req(host, port, "/", tls=False)
        if r and r[0] == 200:
            CHANNELS.append({"type": "basic", "host": host, "port": port,
                             "vendor": "rabbitmq",
                             "note": "RabbitMQ management UI"})
    if (low.startswith("220 ") or "pop3" in low) and port == 110:
        CHANNELS.append({"type": "pop3", "host": host, "port": port,
                         "vendor": None, "note": btext.strip()[:60]})
    if port == 143 and ("imap" in low or low.startswith("* ok")):
        CHANNELS.append({"type": "imap", "host": host, "port": port,
                         "vendor": None, "note": btext.strip()[:60]})
    if port in (25, 587) and (low.startswith("220") or "smtp" in low):
        if "auth" in low:
            CHANNELS.append({"type": "smtp", "host": host, "port": port,
                             "vendor": None, "note": btext.strip()[:60]})
        if agg_ok("smtp-relay"):
            smtp_checks(host, port, exposed, h)
        else:
            add_finding(ex_sev("info"), "services", "SMTP listener",
                        btext.strip()[:80], [],
                        "Open relay NOT tested (mail traffic is "
                        "operationally impactful); test with "
                        "--aggressive-only smtp-relay.", h)
    if port in (1883, 8883) and proto == "tcp":
        CHANNELS.append({"type": "mqtt", "host": host, "port": port,
                         "vendor": None, "anon": "mqtt-anon",
                         "note": "MQTT broker (anonymous CONNECT test)"})
    if port == 3306 and proto == "tcp" and banner:
        CHANNELS.append({"type": "mysql", "host": host, "port": port,
                         "vendor": None,
                         "note": btext.strip()[:60] or "MySQL greeting"})
    if port == 9200:
        r = http_req(host, port, "/")
        if r and r[0] == 200 and b"cluster_" in r[2]:
            add_finding(ex_sev("medium"), "services",
                        "Elasticsearch reachable unauthenticated",
                        "GET / returns cluster info with no auth.", [],
                        "Enable security (xpack), set credentials, "
                        "restrict network.", h)
    if port == 5984:
        r = http_req(host, port, "/")
        if r and r[0] == 200 and b"couchdb" in r[2].lower():
            add_finding(ex_sev("medium"), "services",
                        "CouchDB reachable unauthenticated",
                        "GET / answered (CouchDB welcome). Admin-party "
                        "config likely.", [],
                        "Set admin users (end admin party), bind "
                        "loopback.", h)
    if port in (9090, 9100):
        r = http_req(host, port, "/metrics")
        if r and r[0] == 200 and b"# HELP" in r[2]:
            add_finding(ex_sev("low"), "services",
                        "Prometheus metrics unauthenticated",
                        "GET /metrics -> 200 (information disclosure).",
                        [], "Restrict /metrics (auth, network policy).", h)
    # ---- protocol checks (gated where network-impactful) -----------------
    try:
        if port == 53:
            dns_checks(host, port, proto, exposed, h)
        if port == 123 and proto == "udp":
            ntp_checks(host, port, exposed, h)
        if port in (389, 636) and proto == "tcp":
            ldap_checks(host, port, exposed, h)
        if port == 111:
            rpc_checks(host, port, exposed, h)
        if port == 2049:
            nfs_checks(host, port, exposed, h)
        if port in (445, 139) and proto == "tcp":
            smb_checks(host, port, exposed, h)
        if port in range(6000, 6011) and proto == "tcp":
            x11_checks(host, port, exposed, h)
        if port in (873, 3632) and proto == "tcp":
            rsync_checks(host, port, exposed, h)
        if port == 1433 and proto == "tcp":
            mssql_checks(host, port, exposed, h)
        if port == 1434 and proto == "udp":
            mssql_udp_checks(host, port, exposed, h)
    except Exception as e:
        warn("protocol check %s:%d failed: %s" % (host, port, e))
    # ---- HTTP-ish ports: web checks --------------------------------------
    vendor = None
    if proto == "tcp" and port != 3306:
        r = http_req(host, port, "/")
        if r and r[0] and 100 <= r[0] < 600:
            vendor = web_checks(host, port, False, is_remote,
                                exposed=exposed)
        if tls_handshake(host, port)[0]:
            vendor = web_checks(host, port, True, is_remote,
                                exposed=exposed) or vendor
        if vendor and not any(c.get("vendor") == vendor and
                              c["host"] == host and c["port"] == port
                              for c in CHANNELS):
            CHANNELS.append({"type": "form", "host": host, "port": port,
                             "vendor": vendor,
                             "note": "vendor fingerprint: %s" % vendor})
    # TLS-only check for known TLS ports without HTTP
    if port in (8443, 6443, 2376) and proto == "tcp":
        ver, der = tls_handshake(host, port)
        if ver:
            tls_config_checks(host, port)
    return
def tls_config_checks(host, port):
    """TLS protocol/cert hygiene for a TLS-speaking port."""
    h = host if (ARGS and ARGS.hosts) else "local"
    exposed = bool(ARGS and ARGS.hosts)
    ver, der = tls_handshake(host, port)
    if not ver:
        return
    legacy = tls_legacy_versions(host, port)
    if legacy:
        add_finding("medium", "tls", "Legacy TLS versions accepted",
                    "Server accepted %s handshakes." % ", ".join(legacy),
                    ["accepted: " + ", ".join(legacy)],
                    "Disable TLS 1.0/1.1; require TLS 1.2+.", h)
    else:
        add_finding("info", "tls", "Legacy TLS not accepted (or client "
                    "build refuses to test)",
                    "TLSv1.0/1.1 handshakes did not complete; if your "
                    "OpenSSL build refuses legacy versions this test is "
                    "inconclusive.", [],
                    "Verify TLS 1.2-only config if inconclusive.", h)
    if agg_ok("tls-cipher-scan"):
        tls_cipher_scan(host, port, h, exposed)
    ci = openssl_cert_info(host, port)
    if ci:
        if ci.get("subject") and ci.get("issuer") and \
                ci["subject"] == ci["issuer"]:
            add_finding("medium", "tls", "Self-signed certificate",
                        "Issuer == subject: %s." % ci.get("subject", "")[:80],
                        [], "Use a CA-signed cert (or internal CA).", h)
        na = ci.get("notAfter", "")
        if na:
            import datetime as _dtt
            try:
                exp = _dtt.datetime.strptime(na.strip(), "%b %e %H:%M:%S "
                                             "%Y %Z")
                days = (exp - _dtt.datetime.utcnow()).days
                if days < 0:
                    add_finding("high", "tls", "Expired TLS certificate",
                                "notAfter=%s" % na, [],
                                "Replace the expired certificate.", h)
                elif days < 14:
                    add_finding("medium", "tls",
                                "TLS certificate expiring soon",
                                "notAfter=%s (%d days)." % (na, days), [],
                                "Renew the certificate.", h)
            except ValueError:
                pass
        kb = ci.get("keybits")
        if kb and kb < 2048:
            add_finding("high", "tls", "Weak TLS key size",
                        "Public key is %d bits (<2048)." % kb, [],
                        "Reissue with >=2048-bit key (prefer ECDSA "
                        "P-256/RSA 4096).", h)
    else:
        add_finding("info", "tls", "TLS cert details unavailable",
                    "openssl binary not found; cert hygiene not verified.",
                    [], "Install openssl for full TLS review.", h)


# ---------------------------------------------------------------------------
# DEFAULT CREDENTIAL MODULE — HARD-GATED (approval + danger disclosure).
# Fixed detection list; NOT a brute-forcer: no mutation, no lockout bypass,
# sequential attempts with delay, strict budgets, stop on success.
# ---------------------------------------------------------------------------
VENDOR_CREDS = {
    "grafana": [("admin", "admin", "Grafana default admin/admin")],
    "rabbitmq": [("guest", "guest", "RabbitMQ legacy default guest/guest")],
    "tomcat": [("tomcat", "tomcat", "Tomcat sample users"),
               ("role1", "tomcat", "Tomcat sample users")],
    "sonarqube": [("admin", "admin", "SonarQube default")],
    "splunk": [("admin", "changeme", "Splunk legacy default")],
    "zabbix": [("Admin", "zabbix", "Zabbix frontend default"),
               ("admin", "zabbix", "Zabbix frontend default")],
    "pihole": [("admin", "", "Pi-hole default blank password")],
    "nexus": [("admin", "admin", "Nexus legacy default"),
              ("admin", "admin123", "Nexus legacy default")],
    "synology": [("admin", "admin", "Synology legacy default")],
    "qnap": [("admin", "admin", "QNAP legacy default")],
    "netgear": [("admin", "password", "Netgear default")],
    "linksys": [("admin", "admin", "Linksys default")],
    "tplink": [("admin", "admin", "TP-Link default")],
    "dlink": [("admin", "admin", "D-Link default"),
              ("Admin", "", "D-Link alternate default")],
    "ubiquiti": [("ubnt", "ubnt", "Ubiquiti default")],
    "mikrotik": [("admin", "", "MikroTik legacy default blank")],
    "openwrt": [("root", "", "OpenWrt default root blank")],
    "ddwrt": [("root", "admin", "DD-WRT default")],
    "pfsense": [("admin", "pfsense", "pfSense default")],
    "opnsense": [("root", "opnsense", "OPNsense default")],
    "cisco": [("cisco", "cisco", "Cisco default"),
              ("admin", "cisco", "Cisco common default")],
    "juniper": [("admin", "", "Juniper default blank"),
                ("root", "", "Juniper console default blank"),
                ("netscreen", "netscreen", "ScreenOS default")],
    "fortinet": [("admin", "", "FortiGate default blank")],
    "paloalto": [("admin", "admin", "Palo Alto common default")],
    "sonicwall": [("admin", "admin", "SonicWall default")],
    "hikvision": [("admin", "12345", "HikVision default"),
                  ("admin", "1234", "HikVision variant")],
    "dahua": [("admin", "admin", "Dahua default"),
              ("admin", "888888888", "Dahua XVR default")],
    "axis": [("root", "", "Axis default root blank")],
    "idrac": [("root", "calvin", "Dell iDRAC default")],
    "ilo": [("Administrator", "", "HPE iLO factory default"),
            ("admin", "admin", "iLO common default")],
    "supermicro": [("ADMIN", "admin", "Supermicro default"),
                   ("ADMIN", "supermicro", "Supermicro variant")],
    "esxi": [("root", "", "ESXi default root blank"),
             ("root", "vmware", "ESXi common default")],
    "xerox": [("admin", "1111", "Xerox default"),
              ("admin", "admin", "Xerox variant")],
    "ricoh": [("admin", "", "Ricoh default blank")],
    "canon": [("admin", "7654321", "Canon default"),
              ("admin", "admin", "Canon variant")],
    "brother": [("admin", "access", "Brother default")],
    "oracle": [("system", "manager", "Oracle default"),
               ("sys", "change_on_install", "Oracle default"),
               ("scott", "tiger", "Oracle sample"),
               ("system", "oracle", "Oracle variant")],
    "db2": [("db2admin", "db2admin", "DB2 default")],
    "glassfish": [("admin", "adminadmin", "GlassFish default")],
    "activemq": [("admin", "admin", "ActiveMQ default")],
    "sap": [("ddic", "06071992", "SAP DDIC default"),
            ("sap*", "06071992", "SAP* special user")],
    "elasticsearch": [("elastic", "changeme", "ES 5.x default"),
                      ("elastic", "elastic", "ES common initial")],
    "apc": [("admin", "admin", "APC NMC default"),
            ("apc", "apc", "APC legacy default")],
    "ubuntu_cloud": [("ubuntu", "ubuntu", "Ubuntu cloud image temp user")],
    "ec2": [("ec2-user", "", "AWS EC2 temp user")],
    "centos_cloud": [("centos", "centos", "CentOS cloud temp user")],
    "raspberry": [("pi", "raspberry", "Raspberry Pi OS pre-2021 default")],
}
# Generic list: common defaults + "configuration phase" temporary passwords.
GENERIC_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "password1"),
    ("admin", "password123"), ("admin", "passw0rd"), ("admin", "p@ssw0rd"),
    ("admin", "P@ssw0rd"), ("admin", "123456"), ("admin", "1234"),
    ("admin", "12345"), ("admin", "12345678"), ("admin", "123456789"),
    ("admin", "1234567890"), ("admin", "changeme"), ("admin", "changeme1"),
    ("admin", "temp"), ("admin", "temporary"), ("admin", "welcome"),
    ("admin", "welcome1"), ("admin", "letmein"), ("admin", "default"),
    ("admin", "admin123"), ("admin", "admin1234"), ("admin", "Admin123"),
    ("admin", "Admin@123"), ("admin", "Admin@12345"), ("admin", "admin@123"),
    ("admin", "Passw0rd"), ("admin", "Passw0rd1"), ("admin", "P@ssword1"),
    ("admin", "setup"), ("admin", "newpass"), ("admin", "test123"),
    ("admin", "qwerty"), ("admin", "abc123"), ("admin", "1q2w3e4r"),
    ("admin", "qwe123"), ("admin", "security"), ("admin", "secure"),
    ("admin", "complex"), ("admin", "complexpass"), ("admin", "system"),
    ("admin", "manager"), ("admin", "operator"), ("admin", "secret"),
    ("admin", "infrastructure"), ("admin", "zabbix"), ("admin", ""),
    ("administrator", "administrator"), ("administrator", "admin"),
    ("administrator", "password"), ("administrator", "123456"),
    ("administrator", "changeme"), ("administrator", "welcome1"),
    ("administrator", "P@ssw0rd"), ("administrator", "Admin@123"),
    ("root", "root"), ("root", "toor"), ("root", "password"),
    ("root", "admin"), ("root", "changeme"), ("root", "123456"),
    ("root", "root123"), ("root", "toor123"), ("root", "welcome"),
    ("root", ""), ("user", "user"), ("user", "password"),
    ("user", "123456"), ("guest", "guest"), ("guest", "guest123"),
    ("guest", "password"), ("guest", "123456"), ("test", "test"),
    ("test", "test123"), ("test", "password"), ("operator", "operator"),
    ("operator", "password"), ("service", "service"), ("service", "password"),
    ("support", "support"), ("support", "password"), ("tech", "tech"),
    ("tech", "password"), ("sysadmin", "sysadmin"), ("sysadmin", "password"),
    ("security", "security"), ("security", "password"),
    ("oracle", "oracle"), ("oracle", "oracle123"), ("oracle", "password"),
    ("postgres", "postgres"), ("postgres", "postgres123"),
    ("postgres", "postgres1"), ("postgres", "password"), ("postgres", ""),
    ("mysql", "mysql"), ("mysql", "password"), ("sa", "sa"), ("sa", "sa123"),
    ("sa", "password"), ("sa", ""), ("sa", "P@ssw0rd"),
    ("tomcat", "tomcat"), ("manager", "manager"), ("manager", "role1"),
    ("role1", "role1"), ("pi", "raspberry"), ("pi", "pi"),
    ("ubuntu", "ubuntu"), ("ubuntu", ""), ("ubnt", "ubnt"),
    ("elastic", "changeme"), ("elastic", "elastic"),
    ("jenkins", "jenkins"), ("jenkins", "password"),
    ("graffiti", "graffiti"), ("backup", "backup"), ("nagios", "nagios"),
    ("zabbix", "zabbix"), ("splunk", "changeme"), ("solr", "solr"),
    ("nexus", "nexus"), ("sonar", "sonar"), ("git", "git"),
    ("ansible", "ansible"), ("deploy", "deploy"), ("dev", "dev"),
    ("demo", "demo"), ("sample", "sample"), ("admin1", "admin1"),
    ("admin", "letmein123"), ("admin", "monkey"), ("admin", "dragon"),
    ("admin", "master"), ("admin", "sunshine"), ("admin", "princess"),
    ("admin", "football"), ("admin", "shadow"), ("admin", "michael"),
    ("admin", "superman"), ("admin", "batman"), ("admin", "trustno1"),
    ("admin", "access"), ("admin", "root"), ("admin", "toor"),
    ("admin", "test"), ("admin", "guest"), ("admin", "admin1"),
    ("admin", "administrator"), ("admin", "adm"), ("admin", "pass"),
    ("admin", "pwd"), ("admin", "qazwsx"), ("admin", "1qaz2wsx"),
]


def approve_credentials(channels):
    """Print a full danger disclosure and require typed approval."""
    print("", file=sys.stderr)
    print("=" * 70, file=sys.stderr)
    print("CREDENTIAL CHECKING — EXPLICIT APPROVAL REQUIRED", file=sys.stderr)
    print("=" * 70, file=sys.stderr)
    print("This module will attempt REAL LOGINS against the channels below,",
          file=sys.stderr)
    print("using a FIXED list of default/known-weak passwords (no brute",
          file=sys.stderr)
    print("force, no lockout bypass, sequential, paced, capped):", file=sys.stderr)
    for c in channels:
        print("   %s:%s (%s)%s" % (c["host"], c["port"], c["type"],
              " [%s]" % c["vendor"] if c.get("vendor") else ""),
              file=sys.stderr)
    print("", file=sys.stderr)
    print("REAL RISKS, PLAINLY:", file=sys.stderr)
    print("  * ACCOUNT LOCKOUTS: repeated failures can lock accounts (often", file=sys.stderr)
    print("    after 3-10 tries). Locked-out admins/locks on root are", file=sys.stderr)
    print("    disruptive. 'root' is EXCLUDED on remote hosts unless", file=sys.stderr)
    print("    --include-root is given.", file=sys.stderr)
    print("  * LOG FLOODING / ALERTING: every attempt is logged and can", file=sys.stderr)
    print("    trip IDS/EDR/SIEM alarms and page on-call teams.", file=sys.stderr)
    print("  * SERVICE DISRUPTION: some devices slow down or reboot under", file=sys.stderr)
    print("    repeated bad auth (rare, but real on switches/CPNs/NVRs).", file=sys.stderr)
    print("  * POLICY & LEGAL: login attempts may violate policy or law", file=sys.stderr)
    print("    where you lack authorization. Only run where AUTHORIZED.", file=sys.stderr)
    print("", file=sys.stderr)
    print("Budgets: max %d attempts/service, %d total, %ss delay." %
          (ARGS.max_attempts, ARGS.max_attempts_total, ARGS.delay),
          file=sys.stderr)
    print("=" * 70, file=sys.stderr)
    if ARGS.auto_approve:
        print("[*] --auto-approve supplied: proceeding (disclosed in the "
              "report).", file=sys.stderr)
        return True
    try:
        resp = input("Type APPROVE to continue, anything else to skip: "
                     ).strip()
    except (EOFError, KeyboardInterrupt):
        resp = ""
    return resp == "APPROVE"


# --- per-channel auth implementations (return True on success) -------------
def auth_basic(c, user, pw):
    hdr = {"Authorization": "Basic " + _b64.b64encode(
        ("%s:%s" % (user, pw)).encode()).decode()}
    path = c.get("path", "/")
    r = http_req(c["host"], c["port"], path, headers=hdr, tls=c.get("tls"))
    return r is not None and r[0] not in (401, 403)


def auth_form(c, user, pw):
    form = c.get("form") or {}
    action = form.get("action") or "/"
    if action.startswith("http"):
        try:
            u = _up.urlparse(action)
            host, port, path = u.hostname, u.port or (443 if
                u.scheme == "https" else 80), u.path or "/"
        except Exception:
            return False
        tls = u.scheme == "https"
    else:
        host, port, tls = c["host"], c["port"], c.get("tls", False)
        path = action if action.startswith("/") else "/" + action
    fields = {}
    for i in form.get("fields", []):
        n = i.get("name")
        if not n:
            continue
        t = (i.get("type") or "").lower()
        if t == "password":
            fields[n] = pw
        elif n == form.get("userfield"):
            fields[n] = user
        else:
            fields[n] = i.get("value") or ""
    data = _up.urlencode(fields)
    hdr = {"Content-Type": "application/x-www-form-urlencoded",
           "Authorization": "Basic " + _b64.b64encode(
               ("%s:%s" % (user, pw)).encode()).decode()}
    r = http_req(host, port, path, method="POST", headers=hdr, tls=tls)
    if r is None:
        return False
    st, hdr2, body = r
    if st in (401, 403):
        return False
    txt = body[:4096].decode("utf-8", "replace").lower()
    if _re.search(r"invalid|incorrect|wrong|failed|denied|try again|"
                  r"bad (user|password|credentials)", txt):
        return False
    return st in (200, 301, 302, 303) or "logout" in txt or \
        "welcome" in txt or "dashboard" in txt


def auth_ftp(c, user, pw):
    try:
        f = _ftp.FTP()
        f.connect(c["host"], c["port"], timeout=ARGS.timeout)
        f.login(user, pw)
        f.quit()
        return True
    except Exception:
        try:
            f.close()
        except Exception:
            pass
        return False


def auth_pop3(c, user, pw):
    try:
        s = tcp_connect(c["host"], c["port"], ARGS.timeout)
        if not s:
            return False
        recv_line(s, ARGS.timeout)
        send_line(s, "USER " + user)
        r = recv_line(s, ARGS.timeout).decode("utf-8", "replace")
        if not r.startswith("+OK"):
            send_line(s, "QUIT")
            s.close()
            return False
        send_line(s, "PASS " + pw)
        r = recv_line(s, ARGS.timeout).decode("utf-8", "replace")
        send_line(s, "QUIT")
        s.close()
        return r.startswith("+OK")
    except Exception:
        return False


def auth_imap(c, user, pw):
    try:
        s = tcp_connect(c["host"], c["port"], ARGS.timeout)
        if not s:
            return False
        recv_n(s, 256, ARGS.timeout)
        send_line(s, "a1 LOGIN \"%s\" \"%s\"" % (user, pw))
        r = b""
        for _ in range(5):
            r += recv_line(s, ARGS.timeout)
            if b"a1 " in r:
                break
        send_line(s, "a2 LOGOUT")
        s.close()
        return b"a1 OK" in r
    except Exception:
        return False


def auth_smtp(c, user, pw):
    try:
        s = tcp_connect(c["host"], c["port"], ARGS.timeout)
        if not s:
            return False
        recv_n(s, 512, ARGS.timeout)
        send_line(s, "EHLO cfgscan2026")
        caps = b""
        for _ in range(10):
            caps += recv_line(s, ARGS.timeout)
            if caps.split("\n")[-1][4:8] == "250 ":
                break
        send_line(s, "AUTH LOGIN")
        r = recv_line(s, ARGS.timeout).decode("utf-8", "replace")
        if not r.startswith("334"):
            send_line(s, "QUIT")
            s.close()
            return False
        send_line(s, _b64.b64encode(user.encode()).decode())
        r = recv_line(s, ARGS.timeout).decode("utf-8", "replace")
        if not r.startswith("334"):
            send_line(s, "QUIT")
            s.close()
            return False
        send_line(s, _b64.b64encode(pw.encode()).decode())
        r = recv_line(s, ARGS.timeout).decode("utf-8", "replace")
        send_line(s, "QUIT")
        s.close()
        return r.startswith("235")
    except Exception:
        return False


def auth_mysql(c, user, pw):
    try:
        s = tcp_connect(c["host"], c["port"], ARGS.timeout)
        if not s:
            return False
        hdr = recv_n(s, 4, ARGS.timeout)
        if len(hdr) < 4:
            return False
        plen = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
        payload = recv_n(s, plen, ARGS.timeout)
        s.close()
        if not payload or payload[0] > 10:
            return False
        i = payload.find(b"\x00", 1)
        if i < 0:
            return False
        j = payload.find(b"\x00mysql_native_password", i)
        if j < 0:
            return False
        scramble = payload[i + 5:i + 13] + payload[i + 32:i + 44]
        a = _hash.sha1(pw.encode()).digest()
        b = _hash.sha1(a).digest()
        cch = _hash.sha1(scramble + b).digest()
        token = bytes(x ^ y for x, y in zip(a, cch))
        caps = 0x00088A00
        pl = struct.pack("<I", caps) + struct.pack("<I", 0) + \
            bytes([45]) + b"\x00" * 23 + user.encode() + b"\x00" + \
            bytes([20]) + token + b"mysql_native_password\x00"
        pkt = struct.pack("<I", len(pl))[:3] + b"\x01" + pl
        s = tcp_connect(c["host"], c["port"], ARGS.timeout)
        if not s:
            return False
        s.sendall(pkt)
        hdr2 = recv_n(s, 4, ARGS.timeout)
        if len(hdr2) < 4:
            s.close()
            return False
        plen2 = hdr2[0] | (hdr2[1] << 8) | (hdr2[2] << 16)
        resp = recv_n(s, plen2, ARGS.timeout)
        s.close()
        return bool(resp) and resp[0] == 0x00
    except Exception:
        return False


def auth_ssh(c, user, pw):
    if not which("sshpass") or not which("ssh"):
        return None  # not possible on this box
    cmd = ["sshpass", "-p", pw, "ssh", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
           "-o", "NumberOfPasswordPrompts=1", "-o", "PubkeyAuthentication=no",
           "-l", user, "-p", str(c["port"]), c["host"], "true"]
    try:
        p = _sub.run(cmd, capture_output=True, timeout=ARGS.timeout + 8)
        return p.returncode == 0
    except Exception:
        return False
def run_credential_module(channels):
    """The ONLY state-touching module. Requires --credential-check AND
    typed approval (or --auto-approve). Fixed list, budgets, paced."""
    dedup = []
    seen = set()
    for c in channels:
        key = (c["host"], c["port"], c["type"])
        if key in seen:
            continue
        seen.add(key)
        dedup.append(c)
    channels = dedup
    if not channels:
        return
    if not ARGS.credential_check:
        CRED["declined"] = True
        CRED["skipped"] = ["%s:%s (%s)" % (c["host"], c["port"], c["type"])
                           for c in channels]
        info("Credential module: not requested (--credential-check); "
             "%d auth surface(s) left untested." % len(channels))
        return
    CRED["requested"] = True
    CRED["channels"] = len(channels)
    if not approve_credentials(channels):
        CRED["declined"] = True
        CRED["skipped"] = ["%s:%s (%s)" % (c["host"], c["port"], c["type"])
                           for c in channels]
        warn("Credential module skipped (approval declined).")
        add_finding("info", "credentials",
                    "Credential checks skipped (not approved)",
                    "%d auth surface(s) were left untested: default/"
                    "weak-credential exposure is UNKNOWN for them." %
                    len(channels), [],
                    "Re-run with --credential-check and approve, or "
                    "verify credentials manually.", "local")
        return
    CRED["approved"] = True
    info("Credential module approved: %d channel(s), budgets "
         "(%d/service, %d total, %ss delay)." % (len(channels),
         ARGS.max_attempts, ARGS.max_attempts_total, ARGS.delay))
    total_left = ARGS.max_attempts_total
    remote_mode = bool(ARGS.hosts)
    for c in channels:
        if total_left <= 0:
            CRED["skipped"].append("%s:%s (budget exhausted)" %
                                   (c["host"], c["port"]))
            break
        if c.get("anon") and agg_ok(c["anon"]):
            _time.sleep(ARGS.delay)
            total_left -= 1
            CRED["attempts"] += 1
            ok = False
            if c["type"] == "ftp":
                try:
                    f = _ftp.FTP(timeout=max(ARGS.timeout, 5.0))
                    f.connect(c["host"], c["port"])
                    f.login("anonymous", "cfgscan-probe.invalid")
                    ok = True
                    f.quit()
                except Exception:
                    ok = False
            elif c["type"] == "mqtt":
                ok = mqtt_anon(c["host"], c["port"]) == 0
            if ok:
                add_finding("critical" if remote_mode else "high",
                            "credentials", "Anonymous access ACCEPTED",
                            "Anonymous login accepted on %s:%s (%s)." %
                            (c["host"], c["port"], c["type"]),
                            ["channel: %s" % c.get("note", ""),
                             "aggressive check: %s" % c["anon"]],
                            "Disable anonymous access; require named "
                            "accounts and per-account permissions.",
                            c["host"] if remote_mode else "local",
                            agg=c["anon"])
        pairs = []
        seen = set()
        if c.get("vendor") and c["vendor"] in VENDOR_CREDS:
            for u, p, note in VENDOR_CREDS[c["vendor"]]:
                pairs.append((u, p, "vendor default"))
        for u, p in GENERIC_CREDS:
            pairs.append((u, p, ""))
        if remote_mode and not ARGS.include_root:
            pairs = [x for x in pairs if x[0] not in ("root", "Admin")]
        dedup = []
        for u, p, kind in pairs:
            if (u, p) in seen:
                continue
            seen.add((u, p))
            dedup.append((u, p, kind))
        pairs = dedup[:ARGS.max_attempts][:total_left]
        fn = {"basic": auth_basic, "form": auth_form, "ftp": auth_ftp,
              "pop3": auth_pop3, "imap": auth_imap, "smtp": auth_smtp,
              "mysql": auth_mysql, "ssh": auth_ssh,
              "vnc": None}.get(c["type"])
        if fn is None:
            CRED["skipped"].append("%s:%s (channel type %s not "
                                   "implemented)" % (c["host"], c["port"],
                                                     c["type"]))
            continue
        for user, pw, kind in pairs:
            if total_left <= 0:
                break
            _time.sleep(ARGS.delay)
            try:
                res = fn(c, user, pw)
            except Exception:
                res = False
            if res is None:
                CRED["skipped"].append("%s:%s (%s: needs sshpass/ssh)"
                                       % (c["host"], c["port"], c["type"]))
                break
            CRED["attempts"] += 1
            total_left -= 1
            if res:
                CRED["successes"] += 1
                CRED["successes_list"].append("%s:%s %s/%s (%s)" %
                        (c["host"], c["port"], user, pw, c["type"]))
                sev = "critical" if remote_mode else "high"
                add_finding(sev, "credentials",
                            "Default/known credential ACCEPTED",
                            "Login succeeded with %s%s%s on %s:%s (%s)."
                            % (kind + " " if kind else "", user, "/" +
                               pw if pw != "" else " (empty password)",
                               c["host"], c["port"], c["type"]),
                            ["channel: %s" % c.get("note", "")],
                            "Change the credential immediately; rotate "
                            "any keys/sessions; find how the default "
                            "survived (setup incomplete?).", c["host"]
                            if remote_mode else "local")
                break
    if not CRED["approved"]:
        return
    info("Credential module done: %d attempt(s), %d accepted." %
         (CRED["attempts"], CRED["successes"]))


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
def html_report(path, meta):
    counts = {}
    for f in FINDINGS:
        counts[f["sev"]] = counts.get(f["sev"], 0) + 1
    rows = []
    for sev in sorted(counts, key=lambda s: SEV_ORDER.get(s, 9)):
        rows.append("<span class='pill %s'>%s: %d</span>" %
                    (sev, sev.upper(), counts[sev]))
    body = []
    for f in sorted(FINDINGS, key=lambda x: (SEV_ORDER.get(x["sev"], 9),
                                             x["cat"], x["title"])):
        ev = "".join("<pre>%s</pre>" % _hp2.escape(e or "")
                     for e in f["evidence"]) or "<pre>(none)</pre>"
        body.append(
            "<div class='finding %s'>"
            "<div class='fhead'><span class='sev'>%s</span> "
            "<span class='cat'>%s</span>%s %s</div>"
            "<div class='fdetail'>%s</div>"
            "<div class='fev'>%s</div>"
            "<div class='ffix'><b>How to fix:</b> %s</div></div>" % (
                f["sev"], f["sev"].upper(), _hp2.escape(f["cat"]),
                (" <span class='aggtag'>aggressive:%s</span>" %
                 _hp2.escape(f.get("agg_id", "")) if f.get("agg") else ""),
                _hp2.escape(f["title"]), _hp2.escape(f["detail"]),
                ev, _hp2.escape(f["fix"] or "-")))
    agg_html = ("not used" if not AGG["enabled"] else
                ("scope: %s | executed: %s" %
                 (", ".join(AGG["only"]) or "all",
                  ", ".join(a["id"] for a in AGG["ran"]) or "none")))
    cred_html = (
        "requested: %s, approved: %s, channels: %s, attempts: %s, "
        "accepted: %s%s" % (CRED["requested"], CRED["approved"],
                            CRED["channels"], CRED["attempts"],
                            CRED["successes"],
                            (" — skipped: " + "; ".join(CRED["skipped"]))
                            if CRED["skipped"] else ""))
    html = """<!doctype html><html><head><meta charset="utf-8">
<title>cfgscan2026 report</title><style>
body{font-family:system-ui,sans-serif;margin:24px;background:#111;color:#ddd}
h1{color:#eee} .pill{border-radius:8px;padding:2px 10px;margin-right:6px;
color:#111;font-weight:600}
.pill.critical{background:#ff5252}.pill.high{background:#ff9d43}
.pill.medium{background:#ffd75e}.pill.low{background:#7ed6a5}
.pill.info{background:#8ecae6}
.finding{border:1px solid #444;border-radius:8px;padding:12px;margin:10px 0}
.finding.critical{border-left:8px solid #ff5252}
.finding.high{border-left:8px solid #ff9d43}
.finding.medium{border-left:8px solid #ffd75e}
.finding.low{border-left:8px solid #7ed6a5}
.finding.info{border-left:8px solid #8ecae6}
.fhead{font-weight:600}.sev{margin-right:8px}.cat{color:#9ab;margin-right:8px}
pre{background:#1c1c1c;padding:6px;border-radius:6px;margin:4px 0;
white-space:pre-wrap;font-size:12px}
.ffix{margin-top:6px;color:#aef}
.aggtag{background:#3b2b46;color:#e6d7ff;border-radius:6px;
padding:2px 8px;font-size:11px;margin-right:8px}
.meta{color:#9ab;font-size:13px;margin-bottom:12px}
</style></head><body><h1>cfgscan2026 — configuration &amp; best-practices
findings</h1>
<div class="meta">%s<br>Credential module: %s<br>
Aggressive mode: %s<br>
<b>Scope note:</b> not tested (out of scope): app-specific IDOR (needs real
object IDs), NTLM/Kerberos/SMB auth, VNC password auth, MSSQL/Oracle TDS/TNS
auth, SMTP open-relay (sends mail), SNMP SET operations. IDOR: the unauth
endpoint sweep covers the basics; anything app-specific is a manual follow-up.
</div>
<div>%s</div>
<div class="finding"><div class="fhead">All findings (%d)</div>%s</div>
</body></html>""" % (_hp2.escape(str(meta)), cred_html, agg_html,
                     " ".join(rows), len(FINDINGS), "".join(body))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


def json_out(path, meta):
    doc = {"meta": meta, "cred": CRED, "agg": AGG, "findings": FINDINGS}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1,
                  default=lambda o: o.decode("utf-8", "replace")
                  if isinstance(o, bytes) else str(o))


def tls_cipher_scan(host, port, h, exposed):
    """Enumerate which ciphers the server actually accepts (gated)."""
    weak = ["RC4-MD5", "EXP", "DES-CBC3-SHA", "AES128-SHA", "AES256-SHA",
           "ECDHE-RSA-AES128-SHA", "ECDHE-CAMELLIA128-SHA"]
    modern = ["TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
             "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305"]
    accepted, rejected = [], []
    for c in weak + modern:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("%s@SECLEVEL=0" % c)
            except ssl.SSLError:
                ctx.set_ciphers("ALL@SECLEVEL=0")
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            except Exception:
                pass
            s = socket.create_connection((host, port),
                                         timeout=ARGS.timeout or 4.0)
            ss = ctx.wrap_socket(s, server_hostname=host)
            got = ss.cipher()[0] if ss.cipher() else c
            if got in weak or c in weak:
                accepted.append(got if got in weak else c)
            ss.close()
        except Exception:
            rejected.append(c)
    if not accepted:
        add_finding("info", "tls", "No weak cipher accepted",
                    "Tested %d ciphers; none of the weak set was accepted "
                    "(modern AEAD/ECDHE only)." % (len(weak) + len(modern)),
                    ["rejected: " + ", ".join(sorted(set(rejected))[:14])],
                    "", h, agg="tls-cipher-scan")
        return
    sev = "high" if any("RC4" in a or "EXP" in a or "DES-CBC3" in a
                        for a in accepted) else "medium"
    add_finding(_sev_down(sev, exposed), "tls",
                "Weak TLS ciphers accepted",
                "Server negotiated %s. CBC+SHA1 has no forward secrecy and "
                "is exposed to padding-oracle attacks (Lucky13, ROOS)." %
                ", ".join(sorted(set(accepted))),
                ["accepted: " + ", ".join(sorted(set(accepted))),
                 "rejected: " + ", ".join(sorted(set(rejected))[:12])],
                "Restrict to TLS 1.3 / AEAD with ECDHE "
                "(ECDHE-ECDSA-AES256-GCM-SHA384, CHACHA20-POLY1305).", h,
                agg="tls-cipher-scan")


HDR_MISSING = {}          # (host, missing-header-set) -> ports


def flush_header_findings():
    """Group header gaps by host so the report is not one finding per port."""
    for (host, key), ports in sorted(HDR_MISSING.items()):
        uniq = list(dict.fromkeys(ports))
        add_finding("low", "web", "Missing security headers",
                    "Response lacks recommended security headers on %s." %
                    ", ".join(uniq),
                    ["missing: " + ", ".join(key)],
                    "Add CSP, X-Content-Type-Options, X-Frame-Options, "
                    "Referrer-Policy (and HSTS for HTTPS).", host)


def print_agg_catalog():
    print("AGGRESSIVE MODE — these checks are still read-only, but each can "
          "affect operations:")
    for cid, name, impact in AGG_CATALOG:
        print("  %-22s %s\n%s" % (cid, name, " " * 25 + impact))
    print("\nNothing in this list runs without --aggressive "
          "(or --aggressive-only <id>). Login attempts stay behind the "
          "separate --credential-check gate.")


def build_meta(mode, hosts):
    import datetime as _dtt
    counts = {}
    for f in FINDINGS:
        counts[f["sev"]] = counts.get(f["sev"], 0) + 1
    return {"tool": "cfgscan2026", "version": APP_VER,
            "date": _dtt.datetime.now().isoformat(timespec="seconds"),
            "mode": mode, "hosts": hosts, "counts": counts,
            "aggressive": {"enabled": AGG["enabled"],
                           "scope": AGG["only"] or "all",
                           "executed": AGG["ran"]}}


def summarize():
    counts = {}
    for f in FINDINGS:
        counts[f["sev"]] = counts.get(f["sev"], 0) + 1
    order = ["critical", "high", "medium", "low", "info"]
    parts = ["%s %s" % (counts.get(s, 0), s.upper()) for s in order]
    info("Findings: %d total | %s" % (len(FINDINGS), " | ".join(parts)))
    if AGG["enabled"]:
        info("Aggressive checks executed: %s" %
             (", ".join(a["id"] for a in AGG["ran"]) or "none"))
    for f in sorted(FINDINGS, key=lambda x: (SEV_ORDER.get(x["sev"], 9))):
        if f["sev"] in ("critical", "high"):
            info("  %-9s %-28s %s" % (f["sev"].upper(), f["title"][:28],
                                      f["detail"][:60]))


def main():
    global ARGS
    ap = argparse.ArgumentParser(
        prog="cfgscan2026.sh",
        description="Read-only configuration & best-practices scanner "
                    "(default credentials are HARD-GATED; see "
                    "--credential-check).")
    ap.add_argument("--json-out", metavar="FILE")
    ap.add_argument("--report", metavar="FILE")
    ap.add_argument("--hosts", metavar="FILE",
                    help="remote mode: targets file (one per line: IP, "
                         "IP:port, or IP,port[,port...])")
    ap.add_argument("--ports", metavar="SPEC",
                    help="restrict probing, e.g. 22,80,443,8000-8100")
    ap.add_argument("--credential-check", action="store_true",
                    help="opt in to default-credential checks (requires "
                         "typed approval unless --auto-approve)")
    ap.add_argument("--auto-approve", action="store_true",
                    help="skip the interactive approval (danger still "
                         "disclosed in the report); use only where "
                         "authorized")
    ap.add_argument("--max-attempts", type=int, default=8,
                    help="max attempts per service (default 8)")
    ap.add_argument("--max-attempts-total", type=int, default=40,
                    help="max attempts total (default 40)")
    ap.add_argument("--delay", type=float, default=1.0,
                    help="seconds between attempts (default 1.0)")
    ap.add_argument("--timeout", type=float, default=3.0,
                    help="network timeout in seconds (default 3.0)")
    ap.add_argument("--include-root", action="store_true",
                    help="allow 'root' username attempts on REMOTE hosts "
                         "(dangerous: lockout risk)")
    ap.add_argument("--aggressive", action="store_true",
                    help="opt in to checks that are non-destructive but can "
                         "affect operations (extra traffic, IDS/WAF alerts, "
                         "mail logs, app exception paths). Run only where "
                         "authorised.")
    ap.add_argument("--aggressive-only", metavar="IDS",
                    help="comma-separated subset of aggressive check ids "
                         "(see --list-aggressive); implies --aggressive")
    ap.add_argument("--list-aggressive", action="store_true",
                    help="print the aggressive-mode catalog and exit")
    ap.add_argument("--version", action="version",
                    version="cfgscan2026 v%s" % APP_VER)
    ARGS = ap.parse_args()
    if ARGS.aggressive_only:
        want = [x.strip() for x in ARGS.aggressive_only.split(",") if x.strip()]
        bad = [x for x in want if x not in AGG_IDS]
        if bad:
            warn("unknown aggressive id(s): %s (see --list-aggressive)"
                 % ", ".join(bad))
            raise SystemExit(2)
        ARGS.aggressive_only = want
        ARGS.aggressive = True
    AGG["enabled"] = bool(ARGS.aggressive)
    AGG["only"] = list(ARGS.aggressive_only or [])
    if ARGS.list_aggressive:
        print_agg_catalog()
        raise SystemExit(0)
    if ARGS.aggressive:
        print_agg_catalog()
        if ARGS.aggressive_only:
            info("Aggressive scope: %s" % ", ".join(ARGS.aggressive_only))
    if ARGS.auto_approve and not ARGS.credential_check:
        warn("--auto-approve given without --credential-check; credential "
             "module still will not run without the opt-in flag.")
    mode = "remote" if ARGS.hosts else "local"
    hosts = []
    if ARGS.hosts:
        for line in parse_hosts_file(ARGS.hosts):
            parts = _re.split(r"[,:]\s*", line)
            host = parts[0].strip()
            ports = [int(x) for x in parts[1:] if x.strip().isdigit()]
            hosts.append({"host": host, "ports": ports})
        if ARGS.ports:
            gports = sorted(set(parse_ports(ARGS.ports)))
            for h in hosts:
                if h["ports"]:
                    h["ports"] = [p for p in h["ports"] if p in gports]
                else:
                    h["ports"] = gports
    try:
        if mode == "local":
            scan_local()
        else:
            scan_remote(hosts)
    except SystemExit:
        raise
    except Exception as e:
        warn("scan failed: %s" % e)
        raise SystemExit(2)
    run_credential_module(CHANNELS)
    flush_header_findings()
    meta = build_meta(mode, [h["host"] for h in hosts] if ARGS.hosts
                      else ["local"])
    if ARGS.json_out:
        json_out(ARGS.json_out, meta)
        info("JSON written: %s" % ARGS.json_out)
    if ARGS.report:
        html_report(ARGS.report, meta)
        info("Report written: %s" % ARGS.report)
    summarize()
    bad = any(f["sev"] in ("critical", "high") for f in FINDINGS)
    raise SystemExit(1 if bad else 0)


def scan_local():
    inv = collect_inventory()
    add_finding("info", "meta", "Local configuration scan",
                "Host: %s (%s), kernel %s." % (
                    inv.get("NAME", "?"), inv.get("VERSION_CODENAME", "?"),
                    inv.get("kernel", "?")), [],
                "", "local")
    check_accounts(inv)
    check_ssh(inv)
    check_sudoers(inv)
    check_fs(inv)
    check_core_file_perms(inv)
    check_mount_options(inv)
    check_password_policy(inv)
    check_hardening(inv)
    check_kernel_modules(inv)
    check_boot_integrity(inv)
    check_logging_audit(inv)
    check_services_hygiene(inv)
    check_firewall(inv)
    check_shell_env(inv)
    check_app_configs(inv)
    check_patch_automation(inv)
    check_secrets_files(inv)
    check_containers(inv)
    targets = check_listening(inv)
    info("Listening sockets found: %d" % len(targets))
    ports_note = []
    if ARGS.ports:
        gports = set(parse_ports(ARGS.ports))
        targets = [t for t in targets if t[1] in gports]
        ports_note = sorted(gports)
    for bind, port, proto, proc in targets:
        probe_hosts = ["127.0.0.1"] if bind.startswith("127") else \
            (["127.0.0.1"] if bind in ("0.0.0.0", "::", "*", "") else
             [bind])
        for ph in probe_hosts:
            try:
                probe_port(ph, port, bind, proto, proc, False)
            except Exception as e:
                warn("probe %s:%d failed: %s" % (ph, port, e))
    if ports_note:
        add_finding("info", "meta", "Port restriction active",
                    "Only ports %s were probed (--ports)." % ports_note,
                    [], "", "local")


def scan_remote(hosts):
    add_finding("info", "meta", "Remote scan mode",
                "Local-only checks (file permissions, sudoers, sshd "
                "config, kernel hardening) are NOT applicable to remote "
                "hosts and were skipped.", [],
                "Run cfgscan on each host locally (or via SSH) for full "
                "coverage.", "local")
    info("Remote mode: %d host(s)" % len(hosts))
    for h in hosts:
        host = h["host"]
        ports = h["ports"] or DEFAULT_REMOTE_PORTS
        info("Probing %s (%d port(s))" % (host, len(ports)))
        for port in ports:
            # Some services answer on both protocols and need both probes:
            # DNS (UDP recursion test, TCP AXFR) and rpcbind (UDP/TCP).
            if port in BOTH_PROTO_PORTS:
                ss = tcp_connect(host, port)
                if ss:
                    ss.close()
                    try:
                        probe_port(host, port, "0.0.0.0", "tcp", "", True)
                    except Exception as e:
                        warn("probe %s:%d failed: %s" % (host, port, e))
                try:
                    probe_port(host, port, "0.0.0.0", "udp", "", True)
                except Exception as e:
                    warn("probe %s:%d failed: %s" % (host, port, e))
                continue
            if port in UDP_ONLY_PORTS:
                try:
                    probe_port(host, port, "0.0.0.0", "udp", "", True)
                except Exception as e:
                    warn("probe %s:%d failed: %s" % (host, port, e))
                continue
            s = tcp_connect(host, port)
            if not s:
                continue
            s.close()
            try:
                probe_port(host, port, "0.0.0.0", "tcp", "", True)
            except Exception as e:
                warn("probe %s:%d failed: %s" % (host, port, e))


UDP_ONLY_PORTS = {53, 123, 161, 1434}
BOTH_PROTO_PORTS = {53, 111}          # answered on TCP and UDP
DEFAULT_REMOTE_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 123, 139, 143,
                        161, 443, 445, 587, 1433, 1434, 1521, 1883, 2049, 6000,
                        2375, 2376, 3000, 3306, 3389, 389, 5432, 5900, 636,
                        6379, 6443, 8000, 8080, 8443, 8888, 9000, 9090,
                        9100, 9200, 10250, 11211, 15672, 27017]

main()
CFGSCAN_PY_BUNDLE_2026
python3 "$CFG_TMP" "$@"
exit $?







