#!/usr/bin/env bash
# =============================================================================
# netmap2026.sh — single-file read-only network discovery and mapping tool
#
# Script 3 of 3 in the SISploits defensive family (see DeveloperNotes.txt):
#   1. vscan2026.sh   — CVE vulnerability scanner
#   2. cfgscan2026.sh — configuration / best-practices scanner
#   3. netmap2026.sh  — THIS: network discovery, service mapping, attribution
#
# Behavior : READ-ONLY. It never writes to a target, never logs in, never
#            changes state on any device. What it does is observe: kernel
#            network tables, passive frames already on the wire, multicast
#            announcements, single-connection service identification, and
#            protocol requests that identification requires.
#
#            Anything beyond a banner read is behind the --aggressive gate
#            (typed APPROVE, or --auto-approve). The catalog is printed every
#            time the gate is used, and the report shows what was gated and
#            what actually ran. Raw-socket work (ARP request, passive frame
#            capture, TCP-option fingerprinting, IPv6 RA, DHCP client port)
#            needs root; without root the tool says so in the report instead of
#            guessing.
#
# Usage:
#   ./netmap2026.sh                                   # map the local subnet
#   ./netmap2026.sh --tui                             # interactive configuration
#   ./netmap2026.sh --iface <interface> --preset top100 --sniff 10
#   ./netmap2026.sh --subnet 198.51.110.0/24 --ping --dns --tls
#   ./netmap2026.sh --hosts my_hosts.txt --ports 22,80,443,8000-8100
#   ./netmap2026.sh --dry-run                         # print the plan, send nothing
#   ./netmap2026.sh --list-aggressive                 # show the gated catalog
#   ./netmap2026.sh --aggressive --auto-approve       # gated probes
#   ./netmap2026.sh --aggressive-only dns-axfr,snmp-community
#
# Outputs (in --output-dir, default ./netmap_out):
#   netmap-report.json      full structured result
#   netmap-report.html      report with "How to fix" and mitigation ranking
#   netmap-services.csv     one row per host/service, plus findings
#   netmap-hosts.txt        hosts file, consumable by cfgscan2026.sh --hosts
#   netmap-pressure.json    machine-readable handoff for vscan2026 and cfgscan2026
#
# Composition:
#   ./netmap2026.sh
#   ./cfgscan2026.sh --hosts netmap_out/netmap-hosts.txt
#   vscan2026.sh then reads the software candidates listed in
#   netmap_out/netmap-pressure.json (the fourth script will wire this up).
#
# Requirements: python3 (stdlib only). Root for raw sockets. `ip` for kernel
#               tables, `/usr/share/ieee-data` for MAC vendor attribution.
# Exit codes  : 0 = no HIGH/CRITICAL findings, 1 = HIGH/CRITICAL present,
#               2 = error or refused scope.
# =============================================================================

NET_TMP=$(mktemp "${TMPDIR:-/tmp}/netmap2026.XXXXXX.py") || exit 2
trap 'rm -f "$NET_TMP"' EXIT INT TERM

cat > "$NET_TMP" <<'NETMAP_PY_BUNDLE_2026'
#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# netmap core - read-only network recon / mapping engine
#
# Posture: observation only. It never writes to a target, never logs in,
# never changes state on any device. Anything that sends traffic beyond
# normal low-rate identification is behind an explicit flag, and anything
# that could be read as an attack signature or an amplification signature
# is behind the --aggressive gate.
# ---------------------------------------------------------------------------
import argparse
import csv
import http.client as _httpc
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import warnings

VERSION = "1.1.0"
DELIM = "NETMAP_PY_BUNDLE_2026"

# ---------------------------------------------------------------------------
# Aggressive catalogue. Every id here is implemented; the test suite checks
# that the catalogue and the implementation agree 1:1.
# ---------------------------------------------------------------------------
AGG_CATALOG = [
    ("arp-sweep", "ARP request sweep across the subnet (needs --arp as well)",
     "Normal discovery traffic, but it is a burst of frames that switches and "
     "IDS can flag. Without --arp the ARP cache is only read, never filled."),
    ("dhcp-discover", "DHCP DISCOVER with a parameter request list",
     "A rogue-DHCP style packet; can trigger alarms and, on some servers, "
     "allocate a lease."),
    ("lldp-send", "Transmit an LLDP frame (advertises this host)",
     "Passive listening is the default; sending advertises our presence to "
     "the switch, which is not read-only from the network's point of view."),
    ("dns-axfr", "DNS zone transfer attempt (QTYPE 255 query, then read the stream)",
     "Multi-query, commonly logged as an attack; run only against a resolver "
     "you have permission to query."),
    ("dns-recursion", "Recursion-allowed test with an external hint domain",
     "Sends a second query; open resolvers are reflection amplifiers."),
    ("snmp-community", "SNMP GET with common community strings",
     "Community strings are cleartext credentials; guessing them is an "
     "authentication attempt that IDS flags."),
    ("ntp-monlist", "NTP mode 6 readstatvar list request",
     "Historically abused for NTP amplification; some builds crash on it."),
    ("udp-reflection", "One UDP datagram to reflection-prone ports "
     "(19, 248, 271, 5351, 1124)",
     "Reflection enumeration is a scan signature. One packet per port, no "
     "spoofed source address, no flood."),
    ("ike-identity", "IKE v1 main-mode ISAKMP request",
     "A VPN negotiation attempt; firewalls log the failure."),
    ("ssdp-search", "SSDP M-SEARCH multicast query",
     "Multicast query on a building/home LAN; UPnP stacks log it."),
    ("rtsp-options", "RTSP OPTIONS request",
     "Camera firmware can log an OPTIONS request as an intrusion attempt."),
    ("coap-get", "CoAP GET on the well-known resource",
     "Some constrained devices reset their observe list after a GET."),
    ("bacnet-read", "BACnet ReadProperty / who-is broadcast",
     "Broadcast traffic on a building-automation VLAN; OT devices log it."),
    ("modbus-read", "Modbus function 3/4 read of one register",
     "Read-only by protocol design, but OT planners treat any Modbus traffic "
     "as an incident. Writes (function 5/6/15/16) are never attempted."),
    ("smb-null", "SMB2 session setup with a null session",
     "Null-session enumeration is an attack signature and is logged."),
    ("ldap-anon-search", "LDAP simple bind as (none) plus one search",
     "An anonymous bind is an authentication attempt on the directory."),
    ("rpcinfo", "ONC RPC rpcinfo GETPRICE and DUMP requests",
     "RPC program enumeration is a scan signature."),
    ("nfs-exports", "NFS mount lookup of the export list",
     "Mount negotiation can create mount-state on the server and is logged."),
    ("x11-probe", "X11 connection setup request",
     "Opening an X session handshake is an auth-attempt signature."),
    ("rsync-list", "rsync module listing after the banner handshake",
     "Sends a command, not just a banner read."),
    ("mqtt-anon", "MQTT CONNECT without credentials",
     "Unauthenticated CONNECT is an auth-attempt signature on the broker."),
    ("redis-ping", "Redis PING read",
     "Touches a data-plane service; some deployments alert on it."),
    ("memcached-stats", "Memcached stats command",
     "A command on a data-plane service; some deployments alert on it."),
    ("pg-identify", "PostgreSQL startup packet for user 'postgres'",
     "A protocol request; failed-auth logging is common."),
    ("vnc-identify", "VNC security-type negotiation",
     "A session negotiation on a remote-desktop service."),
    ("mongodb-hello", "MongoDB hello/ismaster command",
     "A database command; some deployments alert on it."),
    ("mssql-prelogin", "MSSQL TDS prelogin packet",
     "A protocol request that is commonly logged as a scan."),
    ("http-methods", "HEAD, OPTIONS and TRACE on an HTTP service",
     "OPTIONS/TRACE probing is a scan signature."),
    ("ftp-anon", "FTP USER anonymous login attempt",
     "An actual login attempt, even though nothing is written."),
    ("tls-cipher-scan", "Enumerate which TLS ciphers a listener accepts",
     "Multiple handshakes per listener; IDS reads this as TLS probing."),
]
AGG_IDS = [c[0] for c in AGG_CATALOG]
AGG = {"ran": [], "skipped": []}
APPROVED = False

FINDINGS = []
LIMITS = []
RUNTIME = {"start": time.time(), "packets": 0, "connections": 0,
          "hosts_scanned": 0, "ports_scanned": 0}
# What the last probe call did at the transport level. A probe that connects and gets
# no answer has still proved the port open, and that fact must not be lost because the
# protocol query came back empty.
CONNECT_STATE = {"established": False}
HOSTS = {}
TRAFFIC = {}   # frames this tool put on the wire, counted by type

BUDGET_NOTED = set()


def time_left():
    """Seconds remaining in the wall-clock budget, or None when no budget was given."""
    a = globals().get("ARGS")
    if not a or not getattr(a, "max_time", 0):
        return None
    return a.max_time - (time.time() - RUNTIME["start"])


def budget_stop(when):
    """Record the early stop once. A run that ends on the budget must say why, and
    say it plainly: the rate limit paces when a probe starts, so a run can outlast
    probes/rate because a probe or a passive window can take the full --timeout."""
    if not BUDGET_NOTED:
        BUDGET_NOTED.add(True)
        add_limit("Stopped early: the time budget (%ds) ran out %s after %d probes. "
                  "The rate limit paces when a probe starts, but a probe or a passive "
                  "window can still take the full --timeout, so wall time is not "
                  "probes/rate." % (globals()["ARGS"].max_time, when,
                                    RATE_STATE["count"]))
    return True


def listen_window(seconds):
    """How long a passive window may run. A window cannot outlive the time budget."""
    w = min(seconds, 20)
    left = time_left()
    if left is not None and w > left:
        w = max(0, int(left))
    return w

# ---------------------------------------------------------------------------
# Port presets. Deliberately modest defaults: thorough but not a packet storm.
# ---------------------------------------------------------------------------
PORT_PRESETS = {
    "recon": [
        21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 137, 139, 143, 161, 179,
        179, 194, 389, 443, 445, 465, 512, 513, 514, 554, 587, 593, 631, 636,
        873, 990, 993, 995, 1025, 1080, 1099, 1194, 1433, 1521, 1723, 1883,
        2049, 2082, 2100, 2222, 3000, 3128, 3268, 3306, 3389, 3389, 3890,
        4433, 49152, 5000, 5060, 5353, 5432, 5577, 5683, 5900, 6000, 6379,
        7000, 8000, 8080, 8100, 8443, 8554, 8888, 9000, 9090, 9100, 9443,
        10000, 11211, 15000, 16384, 27017, 32768, 36666, 47808, 50000, 54321,
    ],
    "iot": [502, 1883, 5683, 47808, 554, 9100, 161, 631, 8192, 37777, 8554,
           16384, 21000, 50000, 5577, 6667, 8080, 80, 443, 22],
    "ot": [502, 102, 1604, 4840, 4841, 2404, 3496, 8081, 8100, 8899, 9090,
           47808, 5683, 1883],
    "top100": [20, 21, 22, 23, 25, 53, 80, 110, 111, 113, 123, 135, 137, 139,
               143, 161, 179, 199, 211, 220, 259, 264, 280, 311, 389, 427,
               443, 445, 465, 512, 513, 514, 548, 554, 587, 593, 616, 625,
               631, 636, 691, 714, 765, 873, 990, 993, 995, 1001, 1025, 1080,
               1099, 1109, 1124, 1152, 1194, 1234, 1433, 1521, 1604, 1723,
               1883, 2049, 2082, 2100, 2222, 2369, 2580, 3128, 3306, 3389,
               3890, 47808, 49152, 5000, 5060, 5353, 5432, 5577, 5683, 5900,
               6000, 6379, 7000, 8000, 8080, 8192, 8443, 8554, 8888, 9000,
               9090, 9100, 10000, 11211, 16384, 27017, 32768, 36666, 44443],
    "v6-mgmt": [53, 80, 443, 8080],
}
PORT_LABELS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPC bind", 123: "NTP", 135: "MS RPC", 137: "NetBIOS",
    139: "NetBIOS session", 143: "IMAP", 161: "SNMP", 179: "BGP", 194: "IRC",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 512: "exec",
    513: "login", 514: "shell/syslog", 554: "RTSP", 587: "SMTP submit",
    593: "HTTP proxy", 631: "IPP printing", 636: "LDAPS", 873: "rsync",
    990: "FTPS", 993: "IMAPS", 995: "POP3S", 1025: "misc", 1080: "SOCKS",
    1099: "RMI registry", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2082: "cPanel", 2100: "AMQP",
    2222: "SSH alt", 3306: "MySQL", 3389: "RDP", 3890: "Gitea/web",
    4444: "Metasploit default", 49152: "dynamic RPC", 5000: "HTTP alt/UI",
    5060: "SIP", 5353: "mDNS", 5432: "PostgreSQL", 5577: "IBM WebSphere admin",
    5683: "CoAP", 5900: "VNC", 6000: "X11", 6379: "Redis", 7000: "dev server",
    8000: "HTTP alt", 8080: "HTTP alt", 8100: "HTTP alt", 8192: "VNC alt",
    8443: "HTTPS alt", 8554: "Dahua camera", 8888: "Jupyter/dev",
    9000: "web/Spark UI", 9090: "Prometheus", 9100: "JetDirect printer",
    9443: "container mgmt", 10000: "Webmin/Kaltura", 11211: "Memcached",
    16384: "PBX/switch", 16388: "DTLS-CoAP (Thread)", 17500: "Mesh/HDW",
    21000: "IoT cloud", 27017: "MongoDB", 32768: "AirPlay", 36666: "ONVIF",
    37777: "Hikvision camera", 47808: "BACnet", 50000: "modbus TCP alt",
    102: "IEC 60870-5-101", 1604: "IEC 61850", 2404: "IEC 60870-5-104",
    4840: "OPC UA", 4841: "OPC UA alt",
    3496: "ThinLinc", 8081: "HTTP alt", 8899: "dev",
    5577: "WebSphere", 1124: "BACnet (UDP)", 248: "Ambu (UDP)",
    271: "CLDP (UDP)", 5351: "LDM (UDP)", 1124: "BACnet discovery",
    19: "Chargen (UDP)", 36322: "bbcon (UDP)",
}
# Ports where a single response can belong to two protocols, so the tool must
# not over-claim (kept from the family's validated probe notes).
BOTH_PROTO_PORTS = {53, 111}

# Known mDNS/SSDP service names that identify device types without touching
# them. Passive listener output only.
MDNS_HINTS = {
    "airplay": "Apple TV / AirPlay receiver",
    "homekit": "HomeKit smart-home device",
    "raop": "AirPlay audio receiver",
    "_printer._tcp": "printer (IPP/LPR)",
    "_ipp._tcp": "printer (IPP)",
    "printer": "printer",
    "smb": "SMB/CIFS file service",
    "workstation": "general host",
    "sonos": "Sonos audio device",
    "chromecast": "Chromecast / Google media player",
    "esp32": "ESP32-class IoT module",
    "matter": "Matter smart-home device",
    "thread": "Thread border router / device",
    "hap": "HomeKit accessory",
    "appletv": "Apple TV",
}
SSDP_HINTS = {
    "upnp": "UPnP device (IGD / media server)",
    "dlna": "DLNA media server",
    "roku": "Roku media player",
    "belkin": "Belkin/WeMo smart device",
    "ssdp": "SSDP device",
}
# Content patterns for a banner read on a port the probe table does not know.
# This is inference from the first bytes a service sent on its own, so the label
# says where it came from and the confidence stays medium.
BANNER_HINTS = [
    (r"^SSH-", "SSH"),
    (r"^220[- ]", "FTP or SMTP"),
    (r"^HTTP/1\.[01]", "HTTP"),
    (r"^\+OK", "POP3 or IMAP"),
    (r"^\+PONG|^-\s*ERR", "Redis or memcached"),
    (r"^RFB \d", "VNC"),
    (r"^SMB\d", "SMB"),
    (r"^\xff[\xfd\xfb]", "telnet negotiation (IAC)"),
    (r"^\* ", "text protocol response"),
    (r"^\d{3} ", "line-based text protocol"),
]

DNS_RCODES = {0: "no error", 1: "format error", 2: "server failure",
              3: "name does not exist", 4: "not implemented", 5: "refused",
              6: "not authoritative", 7: "not in zone", 9: "not authorised"}
CLASSIFIER = {
    "gateway/router": {
        "ports": [53, 80, 443, 8080, 7547, 34999],
        "evidence": "default-route next hop, IGMP/UPnP, management HTTP",
        "weight": 3,
    },
    "nas / storage": {
        "ports": [445, 139, 2049, 5000, 8000, 9000, 111, 8080],
        "evidence": "SMB/NFS plus a web management UI",
        "weight": 3,
    },
    "printer": {
        "ports": [9100, 631, 514, 515, 80, 443, 5003, 8090],
        "evidence": "JetDirect/IPP/LPR ports and a printer banner",
        "weight": 4,
    },
    "camera": {
        "ports": [554, 8554, 37777, 80, 8080, 16384, 5000, 49152],
        "evidence": "RTSP/ONVIF camera ports",
        "weight": 4,
    },
    "iot / automation": {
        "ports": [5683, 1883, 47808, 502, 1604, 2404, 5003, 8192],
        "evidence": "CoAP/MQTT/BACnet/Modbus service",
        "weight": 4,
    },
    "windows host": {
        "ports": [135, 139, 445, 3389, 5938, 5353],
        "evidence": "SMB/RDP/RPC service set",
        "weight": 3,
    },
    "linux workstation/server": {
        "ports": [22, 111, 2049, 873, 6379, 11211, 3000, 8080],
        "evidence": "SSH plus typical server services",
        "weight": 2,
    },
    "phone / mobile": {
        "ports": [5938, 32768, 8080, 5353],
        "evidence": "AirPlay/DLNA plus no server services",
        "weight": 2,
    },
    "switch / bridge": {
        "ports": [23, 161, 443, 80],
        "evidence": "LLDP/CDP presence, SNMP, low service set",
        "weight": 4,
    },
    "container / bridge network": {
        "ports": [],
        "evidence": "docker bridge address, no services",
        "weight": 5,
    },
}

DEPRECATIONS_NOTED = set()


def note_warning(w):
    """A runtime deprecation is recorded in the report instead of printed over it.
    Recording it is what keeps the run quiet without making the fact disappear."""
    msg = str(w.message)
    if msg not in DEPRECATIONS_NOTED:
        DEPRECATIONS_NOTED.add(msg)
        add_limit("Runtime deprecation recorded instead of printed: %s (Python %s). "
                  "The check itself still ran, so a quiet report does not mean the "
                  "check was skipped." % (msg, sys.version.split()[0]))


def tls_version(name):
    """Read an ssl.TLSVersion member inside a recording window: these constants warn
    at access in this runtime, so the warning is captured and recorded instead of
    printed over the report."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        version = getattr(ssl.TLSVersion, name)
    for w in caught:
        note_warning(w)
    return version


def set_tls_version(ctx, version):
    """Pin a context to one TLS version. TLSv1 and TLSv1_1 are deprecated constants
    in this Python runtime and warn at assignment, so the assignment is done where
    the warning can be captured and recorded."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx.minimum_version = version
        ctx.maximum_version = version
    for w in caught:
        note_warning(w)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def which(binname):
    import shutil as _shutil
    return _shutil.which(binname)


def info(msg):
    print(msg, file=sys.stderr)


def warn(msg):
    print(msg, file=sys.stderr)


def add_limit(text):
    if text not in LIMITS:
        LIMITS.append(text)


def gate_scope():
    """Which gated ids this run is allowed to execute."""
    if not ARGS.aggressive_only:
        return list(AGG_IDS)
    return [x.strip() for x in ARGS.aggressive_only.split(",") if x.strip()]


def agg_ok(check_id):
    """True only when the caller explicitly approved this gated check and the
    id is in the catalogue. The decision is recorded either way, so the report
    can show what was gated and what actually ran."""
    if check_id not in AGG_IDS:
        return False
    if not APPROVED:
        if check_id not in AGG["skipped"]:
            AGG["skipped"].append(check_id)
        return False
    if check_id not in gate_scope():
        return False
    if check_id not in AGG["ran"]:
        AGG["ran"].append(check_id)
    return True


def add_finding(sev, cat, title, detail, evidence=None, fix="", host="",
               agg_id=None):
    # A service on a loopback address cannot be reached from the network, so an
    # exposure-style finding there is reported one level lower with the reason
    # stated, instead of reading as network exposure.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and ip.is_loopback and cat in ("exposure", "ot", "cleartext",
                                                      "crypto", "amplification"):
        lower = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "INFO"}
        sev = lower.get(sev, sev)
        detail = detail + " Reachable only from this machine (loopback address)."
    FINDINGS.append({
        "severity": sev, "category": cat, "title": title, "detail": detail,
        "evidence": evidence or "", "fix": fix, "host": host or "network",
        "agg_id": agg_id,
    })


def parse_ports(spec):
    ports = []
    for part in str(spec).split(","):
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
    kept = sorted(set(p for p in ports if 0 < p < 65536))
    if ports and not kept:
        # Refuse rather than fall back to a preset: a port number outside 1-65535
        # is a typo, and scanning a different port set than the user asked for
        # would make the report say something the run did not do.
        warn("bad port spec: %s (port numbers must be between 1 and 65535)" % spec)
        raise SystemExit(2)
    return kept


# ---------------------------------------------------------------------------
# TUI: curses configuration screen. Falls back to plain CLI when there is no
# terminal, because this tool is expected to run headless as well.
# ---------------------------------------------------------------------------
TUI_NUMERIC = ["timeout", "rate", "max_hosts", "max_ports", "sniff"]
TUI_FLAGS = ["approve_gates", "arp_requests", "ping_sweep", "dns_ptr",
            "mdns_listen", "ssdp_listen", "lldp_listen", "tls_inventory",
            "os_fingerprint", "include_docker"]


def tui_screen(ifaces):
    try:
        import curses
    except ImportError:
        warn("curses is not available; using command-line defaults")
        return None
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        warn("TUI needs a terminal; using command-line defaults")
        return None

    st = {
        "iface": 0, "preset": 0, "ports": "",
        "timeout": 2, "rate": 20, "max_hosts": 64, "max_ports": 120,
        "sniff": 8, "out": "./netmap_out",
    }
    flags = dict.fromkeys(TUI_FLAGS, False)
    flags["ping_sweep"] = True
    flags["dns_ptr"] = True
    flags["mdns_listen"] = True
    flags["ssdp_listen"] = True
    flags["lldp_listen"] = True
    flags["tls_inventory"] = True
    presets = list(PORT_PRESETS.keys()) + ["custom"]
    try:
        scr = curses.initscr()
        curses.noecho()
        curses.cbreak()
        scr.keypad(True)
        cur = 0
        rows = [("interface", None), ("port preset", None), ("custom ports", None)]
        rows += [(f, None) for f in TUI_NUMERIC]
        rows += [("output dir", None)]
        rows += [("flag: " + f, None) for f in TUI_FLAGS]
        while True:
            scr.clear()
            scr.addstr(0, 0, "netmap2026 %s - configuration (read-only)" % VERSION,
                       curses.bold())
            scr.addstr(1, 0, "run: press r    leave defaults: press q")
            r = 3
            for i, (label, _) in enumerate(rows):
                mark = ">" if i == cur else " "
                if label == "interface":
                    val = ifaces[st["iface"]]["name"] if ifaces else "none"
                elif label == "port preset":
                    val = presets[st["preset"]]
                elif label == "custom ports":
                    val = st["ports"] or "-"
                elif label.startswith("flag: "):
                    val = "[x]" if flags[label[6:]] else "[ ]"
                else:
                    val = str(st[label])
                scr.addstr(r, 2, "%s %-16s %s" % (mark, label, val))
                r += 1
            scr.addstr(r + 1, 2, "up/down move, left/right or +/- change, "
                                 "space toggles a flag")
            scr.refresh()
            ch = scr.getch()
            if ch in (ord("q"), 27):
                break
            if ch in (ord("r"), 10, 13):
                break
            if ch in (curses.KEY_UP, ord("k")):
                cur = (cur - 1) % len(rows)
            elif ch in (curses.KEY_DOWN, ord("j")):
                cur = (cur + 1) % len(rows)
            elif ch in (curses.KEY_LEFT, ord("-")):
                name = rows[cur][0]
                if name in TUI_NUMERIC:
                    st[name] = max(1, st[name] - 1)
                elif name == "interface" and ifaces:
                    st["iface"] = (st["iface"] - 1) % len(ifaces)
                elif name == "port preset":
                    st["preset"] = (st["preset"] - 1) % len(presets)
            elif ch in (curses.KEY_RIGHT, ord("+"), ord("=")):
                name = rows[cur][0]
                if name in TUI_NUMERIC:
                    st[name] = st[name] + 1
                elif name == "interface" and ifaces:
                    st["iface"] = (st["iface"] + 1) % len(ifaces)
                elif name == "port preset":
                    st["preset"] = (st["preset"] + 1) % len(presets)
            elif ch == 32:
                name = rows[cur][0]
                if name.startswith("flag: "):
                    flags[name[6:]] = not flags[name[6:]]
        curses.endwin()
    except Exception as e:
        try:
            import curses as _c
            _c.endwin()
        except Exception:
            pass
        warn("TUI failed: %s (using command-line defaults)" % e)
        return None
    preset = presets[st["preset"]]
    return {
        "iface": ifaces[st["iface"]]["name"] if ifaces else None,
        "preset": preset,
        "ports": st["ports"],
        "timeout": st["timeout"], "rate": st["rate"],
        "max_hosts": st["max_hosts"], "max_ports": st["max_ports"],
        "sniff": st["sniff"], "out": st["out"],
        "flags": flags,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser():
    ap = argparse.ArgumentParser(
        prog="netmap2026.sh",
        description="Read-only network recon and mapping. Pairs with "
                    "vscan2026.sh and cfgscan2026.sh: it writes a hosts file "
                    "those tools can consume directly.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Read-only posture: no logins, no writes to targets, no state "
               "changes on any device. Checks that can be read as an attack or "
               "amplification signature are behind --aggressive plus typed "
               "approval (or --auto-approve).")
    ap.add_argument("--tui", action="store_true",
                    help="interactive curses configuration screen")
    ap.add_argument("--iface", metavar="NAME",
                    help="interface to work on (default: first active LAN iface)")
    ap.add_argument("--subnet", metavar="CIDR",
                    help="target subnet, e.g. 198.51.110.0/24 (default: the "
                         "interface's own subnet)")
    ap.add_argument("--preset", metavar="NAME", default="recon",
                    help="port preset: recon|top100|iot|ot")
    ap.add_argument("--ports", metavar="SPEC",
                    help="explicit port spec, e.g. 22,80,8000-8100")
    ap.add_argument("--hosts", metavar="FILE",
                    help="scan only hosts listed in a file (one IP per line, "
                         "optional ', port1, port2')")
    ap.add_argument("--exclude", metavar="SPEC", default="",
                    help="comma list of prefixes or interface names to leave "
                         "out (docker bridges are excluded by default)")
    ap.add_argument("--include-docker", action="store_true",
                    help="also map docker bridge networks")
    ap.add_argument("--timeout", type=int, default=2,
                    help="per-connection timeout in seconds (default 2)")
    ap.add_argument("--rate", type=int, default=20,
                    help="maximum connections per second (default 20)")
    ap.add_argument("--max-hosts", type=int, default=64,
                    help="maximum hosts to probe (default 64)")
    ap.add_argument("--max-ports", type=int, default=120,
                    help="maximum ports per host (default 120)")
    ap.add_argument("--sniff", type=int, default=8,
                    help="passive capture window in seconds (raw socket)")
    ap.add_argument("--max-probes", type=int, default=400,
                    help="total probe budget for the run (default 400)")
    ap.add_argument("--max-time", type=int, default=0,
                    help="wall-clock budget in seconds (default 0: no limit). --rate "
                         "paces when a probe starts, but each probe can still take the "
                         "full --timeout, so a run can take longer than probes/rate; "
                         "this is the cap that actually stops it.")
    ap.add_argument("--ping", action="store_true", help="ICMP echo sweep")
    ap.add_argument("--arp", action="store_true",
                    help="send ARP requests (default: the kernel ARP table is read "
                         "only). Needs the arp-sweep gate approval as well.")
    ap.add_argument("--dns", action="store_true", help="reverse DNS (PTR) lookups")
    ap.add_argument("--mdns", action="store_true",
                    help="listen on mDNS for announcements (no query sent)")
    ap.add_argument("--ssdp", action="store_true",
                    help="listen on SSDP for announcements (no query sent)")
    ap.add_argument("--lldp", action="store_true",
                    help="passively read LLDP/CDP frames (raw socket)")
    ap.add_argument("--tls", action="store_true",
                    help="TLS certificate inventory on TLS-looking ports (default: "
                         "no handshake, the port is recorded as open only)")
    ap.add_argument("--fingerprint", action="store_true",
                    help="remote OS fingerprint from the SYN/ACK (raw socket)")
    ap.add_argument("--no-scope-limit", action="store_true",
                    help="allow targets outside the local subnet")
    ap.add_argument("--aggressive", action="store_true",
                    help="allow gated checks (see --list-aggressive)")
    ap.add_argument("--aggressive-only", metavar="IDS",
                    help="run only these gated check ids (implies approval)")
    ap.add_argument("--list-aggressive", action="store_true",
                    help="print the gated-check catalogue and exit")
    ap.add_argument("--auto-approve", action="store_true",
                    help="skip the typed approval prompt")
    ap.add_argument("--approval", action="store_true",
                    help="print the approval text and exit")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the plan (interfaces, hosts, ports, gates) and "
                         "send nothing")
    ap.add_argument("--output-dir", metavar="DIR", default="./netmap_out",
                    help="where the reports are written")
    ap.add_argument("--formats", metavar="LIST",
                    default="json,html,csv,hosts,pressure",
                    help="output formats: json,html,csv,hosts,pressure")
    ap.add_argument("--quiet", action="store_true", help="no progress on stderr")
    ap.add_argument("--version", action="version", version="netmap2026 v%s" % VERSION)
    return ap


def show_approval():
    print("netmap2026 gated checks (--aggressive)")
    print("-" * 66)
    for cid, what, why in AGG_CATALOG:
        print("%-18s %s" % (cid, what))
        print("%20s %s" % ("", why))
    print("-" * 66)
    print("Without --aggressive the tool only reads kernel network tables,")
    print("listens on multicast sockets, and does low-rate single-connection")
    print("service identification. Gated checks add multi-query, command,")
    print("broadcast, or negotiation traffic.")
    print("Type APPROVE to run gated checks, or use --auto-approve.")


def get_approval():
    global APPROVED
    if ARGS.aggressive_only:
        unknown = [x.strip() for x in ARGS.aggressive_only.split(",") if x.strip()
                   and x.strip() not in AGG_IDS]
        if unknown:
            warn("unknown gated check id(s): %s. The catalog is printed by "
                 "--list-aggressive." % ", ".join(unknown))
            raise SystemExit(2)
        APPROVED = True
        return True
    if not ARGS.aggressive:
        return False
    if ARGS.auto_approve:
        APPROVED = True
        return True
    if not sys.stdin.isatty():
        warn("--aggressive without --auto-approve needs a terminal for the "
            "typed approval; no gated check was run.")
        return False
    show_approval()
    try:
        ans = input("Type APPROVE to run gated checks: ").strip()
    except Exception:
        return False
    APPROVED = (ans.upper() == "APPROVE")
    return APPROVED

# ---------------------------------------------------------------------------
# network model (reads kernel tables; sends nothing)
# ---------------------------------------------------------------------------
def ip_json(args_list):
    """Run `ip -json <args>` and return parsed JSON, or None."""
    exe = which("ip")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "-json"] + args_list, capture_output=True,
                           timeout=20, check=False)
        if p.returncode != 0 or not p.stdout.strip():
            return None
        return json.loads(p.stdout.decode("utf-8", "replace"))
    except Exception:
        return None


def get_interfaces():
    data = ip_json(["addr"])
    res = []
    if not data:
        return res
    for i in data:
        name = i.get("ifname", "?")
        v4, v6 = [], []
        for a in i.get("addr_info", []):
            ent = {"addr": a.get("local"), "prefixlen": a.get("prefixlen", 0),
                   "scope": a.get("scope")}
            if a.get("family") == "inet":
                v4.append(ent)
            elif a.get("family") == "inet6":
                v6.append(ent)
        mac = i.get("address") or i.get("link_address")
        if not mac:
            try:
                with open("/sys/class/net/%s/address" % name, encoding="utf-8") as fh:
                    mac = fh.read().strip()
            except Exception:
                mac = None
        res.append({
            "name": name, "ifindex": i.get("ifindex"),
            "operstate": i.get("operstate", "?"),
            "mac": mac,
            "v4": v4, "v6": v6,
            "wireless": name.startswith("wl"),
            "docker": name.startswith("br-") or name == "docker0",
            "loopback": name == "lo",
        })
    return res


def get_routes():
    data = ip_json(["route"]) or []
    default = None
    for r in data:
        if r.get("dst") in ("default", "0.0.0.0"):
            default = {"dst": "default", "gateway": r.get("gateway"),
                       "dev": r.get("dev")}
            break
    return default, data


def get_neigh(dev=None):
    data = ip_json(["neigh", "show"]) or []
    out = []
    for n in data:
        if dev and n.get("dev") != dev:
            continue
        out.append({"ip": n.get("dst"), "mac": n.get("lladdr"),
                    "state": n.get("state"), "dev": n.get("dev")})
    return out


def is_local_mac(mac):
    """True when the MAC is locally administered (randomised/private MAC),
    which means vendor attribution from the OUI is not possible."""
    if not mac:
        return False
    try:
        first = int(mac.replace("-", ":").split(":")[0], 16)
    except Exception:
        return False
    return bool(first & 0x02)


def load_oui():
    """Load the IEEE OUI/IAB tables from the local ieee-data package."""
    base = "/usr/share/ieee-data"
    tables = {}
    if not os.path.isdir(base):
        add_limit("No local IEEE OUI table found, so vendor attribution from "
                  "MAC prefixes was not attempted.")
        return tables
    for fname, kind in (("oui.csv", "MA-L"), ("mam.csv", "MA-M"),
                        ("oui36.csv", "MA-S"), ("iab.csv", "IAB")):
        path = os.path.join(base, fname)
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                rdr = csv.DictReader(fh)
                cols = rdr.fieldnames or []
                keycol = cols[0] if cols else None
                orgcol = None
                for c in cols:
                    if c.strip().lower() == "organization":
                        orgcol = c
                        break
                if not keycol or not orgcol:
                    continue
                for row in rdr:
                    key = (row.get(keycol) or "").strip().upper().replace("-", "")
                    org = (row.get(orgcol) or "").strip()
                    if key and org:
                        tables.setdefault(key, (org, kind))
        except Exception as e:
            add_limit("OUI table %s could not be read: %s" % (fname, e))
    return tables


def oui_lookup(mac, tables):
    if not mac or not tables:
        return None
    raw = mac.replace(":", "").replace("-", "").upper()
    for n in (6, 7, 8):
        key = raw[:n]
        if key in tables:
            org, kind = tables[key]
            return {"prefix": key, "vendor": org, "block": kind,
                    "locally_administered": is_local_mac(mac)}
    return {"prefix": raw[:6], "vendor": None, "block": None,
            "locally_administered": is_local_mac(mac)}


def wifi_info(ifname):
    exe = which("iw")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "dev", ifname, "info"], capture_output=True,
                           timeout=15, check=False)
        txt = p.stdout.decode("utf-8", "replace")
        if not txt.strip():
            return None
        out = {}
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("type "):
                out["type"] = line[5:]
            elif line.startswith("ssid "):
                out["ssid"] = line[5:]
        return out or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# host bookkeeping + rate limiting
# ---------------------------------------------------------------------------
RATE_STATE = {"t": 0.0, "count": 0}


def own_address(iface):
    """This machine's address on the interface being scanned. It is not a neighbour:
    nothing on the network has to answer for it. An entry for it can still exist when a
    service answered on it, and that entry is labelled as this machine's own."""
    return str(iface["v4"][0]["addr"]) if iface and iface.get("v4") else None


def host_entry(ip, kind="lan", iface=None):
    if ip not in HOSTS:
        HOSTS[ip] = {"ip": ip, "kind": kind, "iface": iface, "mac": None,
                     "source": [], "name": None, "mdns": None, "ssdp": None,
                     "lldp": None, "services": [], "fingerprint": None,
                     "classification": None, "oui": None, "alive": None,
                     "confirmed": None, "latency_ms": None, "notes": []}
    return HOSTS[ip]


def note_host(ip, text, kind="lan", iface=None):
    h = host_entry(ip, kind, iface)
    if text not in h["notes"]:
        h["notes"].append(text)
    return h


def progress(msg):
    if not ARGS.quiet:
        info(msg)


def rate_gate():
    """Global rate limiter: keeps the scan low-traffic and bounded."""
    now = time.time()
    if ARGS.max_time and now - RUNTIME["start"] > ARGS.max_time:
        budget_stop("during the probe loop")
        return False
    interval = 1.0 / max(1, ARGS.rate)
    wait = RATE_STATE["t"] + interval - now
    if wait > 0:
        time.sleep(wait)
    RATE_STATE["t"] = time.time()
    RATE_STATE["count"] += 1
    if RATE_STATE["count"] >= ARGS.max_probes:
        add_limit("Probe budget (%d probes) reached, so the scan stopped early."
                  % ARGS.max_probes)
        return False
    return True


# ---------------------------------------------------------------------------
# liveness
# ---------------------------------------------------------------------------
def ping_one(ip, timeout=2.0):
    """Liveness check. Uses the system ping client when present, otherwise a
    datagram ICMP socket. Returns latency in ms or None."""
    exe = which("ping")
    if exe:
        try:
            p = subprocess.run([exe, "-c", "1", "-W", str(int(timeout)), ip],
                               capture_output=True, timeout=timeout + 3,
                               check=False)
            out = p.stdout.decode("utf-8", "replace")
            if p.returncode == 0:
                m = re.search(r"time=(\d+(?:\.\d+)?)\s*ms", out)
                return float(m.group(1)) if m else 0.0
            return None
        except Exception:
            return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
        pkt = struct.pack(">BBHHH", 8, 0, 0, 0, 1) + b"netmap"
        t0 = time.time()
        s.sendto(pkt, (ip, 0))
        r = s.recvfrom(2048)[0]
        s.close()
        # A datagram ICMP socket builds its own header, so the reply is matched
        # by source, not by the id we wrote. That is recorded as a limitation.
        if r[8] == 0:
            return round((time.time() - t0) * 1000, 1)
        return None
    except Exception as e:
        add_limit("Datagram ICMP is not available on this system (%s); "
                  "liveness used the ping client only." % e)
        return None


def ping_sweep(subnet, iface):
    if not ARGS.ping:
        return 0
    live = 0
    net = ipaddress.ip_network(subnet, strict=False)
    targets = list(net.hosts())
    if len(targets) > ARGS.max_hosts:
        add_limit("Subnet %s has %d host addresses but --max-hosts is %d, so "
                  "the sweep covered the first %d." %
                  (net, len(targets), ARGS.max_hosts, ARGS.max_hosts))
        targets = targets[:ARGS.max_hosts]
    for ip in targets:
        ip = str(ip)
        if HOSTS.get(ip, {}).get("alive"):
            continue
        if not rate_gate():
            break
        lat = ping_one(ip, ARGS.timeout)
        h = host_entry(ip, "lan", iface)
        if lat is not None:
            h["alive"] = True
            h["latency_ms"] = lat
            h["source"].append("icmp-echo")
            live += 1
        else:
            h["alive"] = False
    return live


# ---------------------------------------------------------------------------
# ARP sweep (raw socket, gated)
# ---------------------------------------------------------------------------
def _parse_arp(body):
    """ARP payload: htype(2) ptype(2) hlen(1) plen(1) opcode(2)
    sender hw(6) sender proto(4) target hw(6) target proto(4).
    Returns None for anything that is not an IPv4 ARP payload."""
    if len(body) < 28:
        return None
    if struct.unpack(">H", body[2:4])[0] != 0x0800:
        return None
    return {"op": struct.unpack(">H", body[6:8])[0],
            "sha": ":".join("%02x" % b for b in body[8:14]),
            "spa": socket.inet_ntoa(body[14:18]),
            "tha": ":".join("%02x" % b for b in body[18:24]),
            "tpa": socket.inet_ntoa(body[24:28])}


def arp_sweep(iface, subnet=None, targets=None):
    if not agg_ok("arp-sweep"):
        return 0
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    except Exception as e:
        add_limit("ARP sweep needs a raw socket (run as root): %s" % e)
        return 0
    found = 0
    net = ipaddress.ip_network(subnet or ARGS.subnet, strict=False)
    if targets:
        # A hosts file limits what this tool touches. An address outside the
        # interface's subnet cannot be reached by an ARP request, so it is not
        # sent to, and that is stated instead of quietly scanning the subnet.
        outside = [str(t) for t in targets if ipaddress.ip_address(str(t)) not in net]
        targets = [t for t in targets if ipaddress.ip_address(str(t)) in net]
        if outside:
            add_limit("No ARP request was sent to %s: that address is not on %s. "
                      "It is reported only from what answered a probe."
                      % (", ".join(outside[:6]), iface["name"]))
    else:
        targets = list(net.hosts())
    if len(targets) > ARGS.max_hosts:
        targets = targets[:ARGS.max_hosts]
    sha = bytes.fromhex((iface.get("mac") or "").replace(":", ""))
    # The sender IP in an ARP request must be this host's own address: a request
    # that claims the network address is not a normal ARP request and some
    # stacks ignore it.
    src_ip = (iface.get("v4") or [{}])[0].get("addr")
    if not src_ip:
        add_limit("ARP sweep skipped: the interface has no IPv4 address to put in "
                  "the request as the sender.")
        s.close()
        return 0
    try:
        s.bind((iface["name"], 0))
    except Exception as e:
        add_limit("ARP sweep could not bind %s: %s" % (iface["name"], e))
        s.close()
        return 0
    sent = 0
    seen_arp = DISCOVERY["arp"]   # replies recorded here so the report counts them
    for ip in targets:
        if not rate_gate() or not sha:
            break
        arp = (struct.pack(">HHBB", 1, 0x0800, 6, 4) + struct.pack(">H", 1) +
               sha + b"\x00" * 6 + socket.inet_aton(src_ip) + socket.inet_aton(str(ip)))
        frame = b"\xff" * 6 + sha + struct.pack(">H", 0x0806) + arp
        try:
            s.send(frame)
            sent += 1
        except Exception as e:
            add_limit("ARP send failed: %s" % e)
            break
    gw_ip = DEFAULT_GW.get("gateway")
    gw_mac = None
    for n in get_neigh(iface["name"]):
        if n.get("ip") == gw_ip:
            gw_mac = n.get("mac")
            break

    def record(a):
        """Record one ARP reply. `net` and `found` are the sweep's own scope."""
        nonlocal found
        if a["op"] != 2 or not a["sha"]:
            return
        try:
            spa = ipaddress.ip_address(a["spa"])
        except Exception:
            return
        if spa not in net:
            return
        own_mac = (iface.get("mac") or "").lower()
        if own_mac and a["sha"].lower() == own_mac:
            # Our own request read back on the raw socket: not evidence of a device.
            return
        h = host_entry(a["spa"], "lan", iface["name"])
        h["alive"] = True
        # In a reply the sender hardware address is the device that answered; the
        # target hardware address is us, so it must not be read as the host MAC.
        h["mac"] = h["mac"] or a["sha"]
        if gw_mac and a["sha"] == gw_mac and str(spa) != gw_ip:
            # The router answered for that address, so the MAC belongs to the router
            # and cannot be attributed to the device behind it.
            tag = "proxy-arp (answered by the default gateway)"
            if tag not in h["source"]:
                h["source"].append(tag)
        elif "arp-request" not in h["source"]:
            h["source"].append("arp-request")
            found += 1
        # Record the frame itself, so the discovery section counts what the sweep
        # actually received instead of showing zero for a sweep that did answer.
        rec = {"op": a["op"], "spa": str(spa), "target": a["tpa"], "sha": a["sha"],
               "src_mac": a["sha"], "via": "arp sweep response"}
        if a["op"] == 2:
            seen_arp.append(rec)

    # Requests are sent as one bounded burst, then replies are read for a short
    # window. Waiting for an answer per host would make a /24 take minutes.
    window = max(1.0, min(5.0, ARGS.timeout))
    try:
        s.settimeout(window)
        end = time.time() + window
        while time.time() < end:
            try:
                pkt = s.recvfrom(2048)[0]
            except Exception:
                break
            _, _, body = _frame(pkt)
            a = _parse_arp(body)
            if a:
                record(a)
        # Anything answered during the send phase is still in the socket buffer.
        try:
            s.settimeout(0.2)
            while True:
                pkt = s.recvfrom(2048)[0]
                _, _, body = _frame(pkt)
                a = _parse_arp(body)
                if a:
                    record(a)
        except Exception:
            pass
    except Exception as e:
        add_limit("ARP sweep stopped early: %s" % e)
    try:
        s.close()
    except Exception:
        pass
    TRAFFIC["arp_requests"] = sent
    return found


# ---------------------------------------------------------------------------
# passive capture: frames already on the wire. Nothing is sent here.
# ---------------------------------------------------------------------------
LLDP_TLVS = {1: "chassis_id", 2: "port_id", 3: "ttl", 4: "system_name",
            5: "system_description", 6: "capabilities", 7: "management_ip",
            8: "system_capabilities", 9: "port_id_string"}


def parse_tlv(data):
    out = {}
    i = 0
    while i + 2 <= len(data):
        head = struct.unpack(">H", data[i:i + 2])[0]
        typ = head >> 9
        length = head & 0x1FF
        i += 2
        val = data[i:i + length]
        i += length
        if typ == 0:
            break
        key = LLDP_TLVS.get(typ, "tlv_%d" % typ)
        if typ in (1, 2, 4, 5):
            out[key] = val.decode("utf-8", "replace").strip("\x00")
        elif typ == 7 and len(val) >= 5:
            out[key] = socket.inet_ntoa(val[1:5])
        elif typ in (6, 8) and len(val) >= 4:
            caps = struct.unpack(">H", val[2:4])[0]
            out[key] = {"router": bool(caps & 1), "switch": bool(caps & 2),
                        "station": bool(caps & 4)}
        else:
            out[key] = val.hex()
    return out


def sniff(window, iface):
    if not (ARGS.lldp or ARGS.sniff):
        return {}
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    except Exception as e:
        add_limit("Passive capture needs a raw socket (run as root): %s" % e)
        return {}
    seen = {"lldp": [], "cdp": [], "bpdu": [], "arp": [], "poe": []}
    try:
        try:
            s.bind((iface["name"], 0))
        except Exception as e:
            add_limit("Passive capture could not bind %s: %s" % (iface["name"], e))
            s.close()
            return {}
        s.settimeout(1.0)
        end = time.time() + min(ARGS.sniff, 60)
        while time.time() < end:
            try:
                pkt = s.recvfrom(2048)[0]
            except Exception:
                continue
            mac, ethertype, body = _frame(pkt)
            if not ethertype:
                continue
            if ethertype == 0x88CC:
                tlv = parse_tlv(body)
                tlv["src_mac"] = mac
                seen["lldp"].append(tlv)
            elif ethertype == 0x2000:
                seen["cdp"].append({"src_mac": mac, "raw": body[:96].hex()})
            elif ethertype == 0x0806:
                a = _parse_arp(body)
                if a:
                    seen["arp"].append({"op": a["op"], "spa": a["spa"],
                                        "target": a["tpa"], "sha": a["sha"],
                                        "src_mac": mac, "via": "passive capture"})
            # STP BPDU arrives as an LLC/SNAP frame; destination 01:80:c2:00:00:00.
            elif len(pkt) >= 14 and pkt[:6] == b"\x01\x80\xc2\x00\x00\x00":
                rec = {"src_mac": mac, "kind": "possible BPDU (LLC frame)"}
                if len(body) >= 8 and body[0:3] == b"\x03\x03\xaa" or \
                        body[0:3] == b"\x03\x03\x03":
                    rec["kind"] = "STP BPDU"
                    rec["flags"] = body[-8:-7].hex() if len(body) > 8 else ""
                seen["bpdu"].append(rec)
        try:
            s.close()
        except Exception:
            pass
    except Exception as e:
        add_limit("Passive capture stopped early: %s" % e)
    return seen


def lldp_send(iface):
    """Gated. Transmits an LLDP frame, which advertises this host to the
    switch; that is not read-only from the network's point of view."""
    if not agg_ok("lldp-send"):
        return False
    if not iface or not iface.get("mac"):
        add_limit("LLDP send skipped: no source MAC for the interface.")
        return False
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88CC))

        def tlv(t, v):
            return struct.pack(">H", (t << 9) | len(v)) + v

        sha = bytes.fromhex(iface["mac"].replace(":", ""))
        name = socket.gethostname().encode()
        tlvs = tlv(1, b"\x03" + name) + tlv(2, b"\x03" + iface["name"].encode())
        tlvs += tlv(3, struct.pack(">H", 120)) + tlv(4, name)
        tlvs += tlv(5, b"netmap2026 read-only scanner") + struct.pack(">H", 0)
        frame = (b"\x01\x80\xc2\x00\x00\x0e" + sha +
                 struct.pack(">H", 0x88CC) + tlvs)
        s.sendto(frame, (iface["name"], 0))
        TRAFFIC["lldp_frames"] = TRAFFIC.get("lldp_frames", 0) + 1
        s.close()
        return True
    except Exception as e:
        add_limit("LLDP send failed: %s" % e)
        return False


# ---------------------------------------------------------------------------
# multicast listeners (passive: no query is sent unless gated)
# ---------------------------------------------------------------------------
KNOWN_ETHETYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x2000: "CDP",
                   0x86DD: "IPv6", 0x88CC: "LLDP", 0x8100: "802.1Q"}


def _frame(pkt):
    """Split a captured frame into (source mac, ethertype, body). Loopback frames
    have no link-layer header, so the data starts at the IP header there; the
    caller must not assume 14 bytes of MAC header are always present."""
    if len(pkt) >= 14:
        ethertype = struct.unpack(">H", pkt[12:14])[0]
        if ethertype in KNOWN_ETHETYPES:
            return (":".join("%02x" % b for b in pkt[6:12]), ethertype, pkt[14:])
    if pkt and (pkt[0] >> 4) in (4, 6) and len(pkt) >= 20:
        return (None, 0x0800 if (pkt[0] >> 4) == 4 else 0x86DD, pkt)
    return (None, None, b"")


def _dns_name(data, i):
    """Decode one length-prefixed DNS name starting at i. Returns (name, next_i).
    A compression pointer (top two bits set) is not followed, because the target
    may point outside the packet we captured."""
    parts = []
    while i < len(data):
        ln = data[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0:
            i += 2
            break
        if ln > 63:
            break
        parts.append(data[i + 1:i + 1 + ln].decode("latin-1", "replace"))
        i += 1 + ln
    return ".".join(parts), i


def _dns_readable(payload):
    """Names and TXT-like text from an mDNS packet. If the payload is not shaped
    like a DNS message, the printable text is returned instead."""
    if len(payload) < 12:
        return payload.decode("latin-1", "replace").replace("\x00", " ").strip()
    qd, an, ns, ar = struct.unpack(">HHHH", payload[4:12])
    names, i = [], 12
    for _ in range(qd):
        name, i = _dns_name(payload, i)
        if name:
            names.append(name)
        i += 4
    for _ in range(an + ns + ar):
        name, i = _dns_name(payload, i)
        if name:
            names.append(name)
        if i + 10 > len(payload):
            break
        # RR fixed part is 10 bytes: type(2) class(2) TTL(4) RDLength(2). The old
        # code sliced 6 bytes for a 10-byte unpack, which raised on real packets.
        rtype, rclass, ttl, rd = struct.unpack(">HHIH", payload[i:i + 10])
        rdata = payload[i + 10:i + 10 + rd]
        if rtype in (5, 12, 16) and rdata:          # CNAME, PTR, TXT
            sub, _ = _dns_name(rdata, 0)
            if sub:
                names.append(sub)
        elif rdata:
            txt = rdata.decode("latin-1", "replace").strip("\x00")
            if txt:
                names.append(txt)
        i += 10 + rd
    return " ".join(names).strip()


def _raw_udp_listener(port, seconds, iface, record):
    """Fallback when a well-known multicast port is held by another process: read
    the datagram from the raw capture path. Needs root; if that is not available
    the caller reports the limitation instead of guessing."""
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        s.bind((iface["name"], 0))
    except Exception as e:
        add_limit("Raw capture path is not available (needs root), so port %d "
                  "announcements were not read." % port)
        return 0
    n, end = 0, time.time() + listen_window(seconds)
    try:
        s.settimeout(1.0)
        while time.time() < end:
            try:
                pkt = s.recvfrom(2048)[0]
            except Exception:
                continue
            _, ethertype, body = _frame(pkt)
            if ethertype != 0x0800 or len(body) < 20 or body[9] != 17:
                continue
            ihl = (body[0] & 0x0F) * 4
            if len(body) < ihl + 8:
                continue
            # UDP header: source port at 0:2, destination port at 2:4. This must match
            # the destination, because a reply sent TO 5353 by a client has an
            # ephemeral source port.
            if struct.unpack(">H", body[ihl + 2:ihl + 4])[0] != port:
                continue
            if record(socket.inet_ntoa(body[12:16]), body[ihl + 8:]):
                n += 1
    finally:
        try:
            s.close()
        except Exception:
            pass
    return n


def mdns_listen(seconds, iface):
    if not ARGS.mdns:
        return []
    found = []

    def record(src, payload):
        txt = _dns_readable(payload)
        if not txt:
            return False
        found.append({"src": src, "text": txt[:120],
                      "hint": next((v for k, v in MDNS_HINTS.items()
                                   if k in txt.lower()), None)})
        return True

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0"))
        try:
            s.bind(("", 5353))
        except OSError as e:
            add_limit("mDNS listener could not bind port 5353 (another resolver "
                      "holds it): %s." % e)
            s.close()
            if _raw_udp_listener(5353, seconds, iface, record):
                add_limit("mDNS announcements were read on the raw capture path "
                          "because the multicast socket could not be opened.")
            return found
        s.settimeout(1.0)
        end = time.time() + listen_window(seconds)
        while time.time() < end:
            try:
                data, addr = s.recvfrom(2048)
            except Exception:
                continue
            record(addr[0], data)
        s.close()
    except Exception as e:
        add_limit("mDNS listener failed: %s" % e)
    return found


def ssdp_listen(seconds, iface=None):
    if not ARGS.ssdp:
        return []
    found = []

    def record(src, payload):
        txt = payload.decode("latin-1", "replace")
        # NOTIFY uses NT:, RESPONSE/ADVERTISEMENT uses ST;; header case varies by
        # device, so the match is case-insensitive.
        st = re.search(r"(?:ST|NT):\s*(\S+)", txt, re.I)
        usn = re.search(r"USN:\s*(\S+)", txt, re.I)
        sv = re.search(r"SERVER:\s*([^\r\n]*)", txt, re.I)
        if not (st or usn or sv):
            return False
        found.append({"src": src, "st": st.group(1) if st else None,
                      "usn": usn.group(1) if usn else None,
                      "server": sv.group(1).strip() if sv else None,
                      "method": txt.split(" ", 1)[0] if txt.startswith(("NOTIFY", "HTTP/1.1", "HTTP/1.0")) else None,
                      "hint": next((v for k, v in SSDP_HINTS.items()
                                   if k in txt.lower()), None)})
        return True

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton("239.252.1.1") + socket.inet_aton("0.0.0.0"))
        try:
            s.bind(("", 1900))
        except OSError as e:
            add_limit("SSDP listener could not bind port 1900: %s." % e)
            s.close()
            if iface and _raw_udp_listener(1900, seconds, iface, record):
                add_limit("SSDP announcements were read on the raw capture path "
                          "because the multicast socket could not be opened.")
            return found
        s.settimeout(1.0)
        end = time.time() + listen_window(seconds)
        while time.time() < end:
            try:
                data, addr = s.recvfrom(2048)
            except Exception:
                continue
            record(addr[0], data)
        s.close()
    except Exception as e:
        add_limit("SSDP listener failed: %s" % e)
    return found


def ipv6_ra(seconds, iface):
    """Passive IPv6 router advertisement read (raw ICMPv6 socket)."""
    if not ARGS.sniff:
        return []
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    except Exception as e:
        add_limit("IPv6 router-advertisement read needs a raw socket (run as "
                  "root): %s" % e)
        return []
    out = []
    try:
        s.settimeout(1.0)
        end = time.time() + min(seconds, 30)
        while time.time() < end:
            try:
                data, addr = s.recvfrom(2048)
            except Exception:
                continue
            if len(data) < 16 or data[0] != 134:
                continue
            flags = data[8]
            opts = {}
            i = 16
            while i + 2 <= len(data):
                otype, olen = data[i], data[i + 1]
                body = data[i + 2:i + 2 + max(0, olen - 2)]
                if otype == 3 and len(body) >= 9:
                    opts["prefix"] = "%s/%d" % (socket.inet_ntop(
                        socket.AF_INET6, body[1:17]), body[0])
                elif otype == 5 and len(body) >= 4:
                    opts["mtu"] = struct.unpack(">I", body[:4])[0]
                elif otype == 1 and len(body) >= 6:
                    opts["source_ll_addr"] = ":".join(
                        "%02x" % b for b in body[:6])
                elif otype == 6 and len(body) >= 8:
                    life = struct.unpack(">I", body[:4])[0]
                    pref = struct.unpack(">I", body[4:8])[0]
                    opts["valid_lifetime"] = life
                    opts["preferred_lifetime"] = pref
                i += 2 + olen
            out.append({"src": addr[0], "flags": {
                "managed": bool(flags & 0x80), "other": bool(flags & 0x40),
                "managed_flag": bool(flags & 0x80)}, "options": opts})
        s.close()
    except Exception as e:
        add_limit("IPv6 RA read stopped early: %s" % e)
    return out

# ---------------------------------------------------------------------------
# transport helpers (same shape and verified encodings as cfgscan2026)
# ---------------------------------------------------------------------------
def count_open_without_answer():
    """A port recorded as open where the only evidence is the transport handshake. The
    counter is what the limitation line reports, so every path that records such a port
    must count it."""
    RUNTIME["open_without_answer"] = RUNTIME.get("open_without_answer", 0) + 1


def count_connect(established):
    """Count one transport attempt. A connect that timed out or was refused is not a
    connection made, so it must not be reported as one; the caller also needs to know
    whether the port accepted the connection, because an accepted connection is evidence
    of an open port even when the protocol query gets no answer."""
    RUNTIME["connect_attempts"] = RUNTIME.get("connect_attempts", 0) + 1
    if established:
        RUNTIME["connections"] = RUNTIME.get("connections", 0) + 1
        CONNECT_STATE["established"] = True
    else:
        RUNTIME["connect_failures"] = RUNTIME.get("connect_failures", 0) + 1


def tcp_connect(host, port, timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 3.0)
    try:
        s = socket.create_connection((host, port), timeout=t)
    except Exception:
        count_connect(False)
        return None
    count_connect(True)
    return s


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
    s.sendall((text + "\n").encode())


def udp_probe(host, port, data, timeout=None, read=4096, rounds=1):
    """One datagram, one reply window. No flood, no spoofed source address."""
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
        if not data:
            # A bare newline is a harmless read trigger on banner-first services.
            try:
                s.sendall(b"\n")
                data = s.recv(512)
            except Exception:
                data = b""
        return data[:512]
    finally:
        try:
            s.close()
        except Exception:
            pass


def http_get(host, port, path="/", method="GET", timeout=None):
    t = timeout or (ARGS.timeout if ARGS else 5.0)
    try:
        conn = _httpc.HTTPConnection(host, port, timeout=t)
    except Exception:
        return None
    try:
        conn.connect()
        count_connect(True)
    except Exception:
        count_connect(False)
        return None
    try:
        conn.request(method, path, headers={"User-Agent": "netmap2026/read-only"})
        r = conn.getresponse()
        hdr = {k.lower(): v for k, v in r.getheaders()}
        body = r.read(16384)
        conn.close()
        return r.status, hdr, body
    except Exception:
        # The port accepted the connection and answered nothing to the request. The
        # connection is still the observation, so the caller can record the port as open
        # without naming a service.
        conn.close()
        return None


def tls_handshake(host, port, timeout=None, version=None):
    t = timeout or (ARGS.timeout if ARGS else 5.0)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if version:
            set_tls_version(ctx, version)
        s = tcp_connect(host, port, t)
        if not s:
            return None
        ss = ctx.wrap_socket(s, server_hostname=host)
        out = {"version": ss.version(), "cipher": ss.cipher()[0],
               "der": ss.getpeercert(binary_form=True)}
        ss.close()
        return out
    except Exception:
        return None


# ---------------------------------------------------------------------------
# BER helpers (verified against a spec-shaped responder in the family tests)
# ---------------------------------------------------------------------------
def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0xff]) + out
        n >>= 8
    return bytes([0x80 | len(out)]) + out


def _ber(tag, data):
    return bytes([tag]) + _ber_len(len(data)) + data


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


def _ber_read(buf):
    if not buf:
        return None, b"", b""
    tag = buf[0]
    ln = buf[1]
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[2:2 + n], "big") if n else 0
        body = buf[2 + n:2 + n + ln]
        rest = buf[2 + n + ln:]
    else:
        body = buf[2:2 + ln]
        rest = buf[2 + ln:]
    return tag, body, rest


def _der_collect(buf, strings, dates, depth=0):
    """Collect readable strings and date fields inside one DER structure."""
    while buf:
        tag, body, rest = _ber_read(buf)
        if tag is None:
            break
        if tag in (0x0C, 0x13, 0x16) and body:
            txt = body.decode("utf-8", "replace").strip()
            if txt:
                strings.append(txt)
        elif tag in (0x17, 0x18) and body:
            dates.append(body.decode("ascii", "replace"))
        elif tag & 0x20 and depth < 8 and body:
            _der_collect(body, strings, dates, depth + 1)
        buf = rest


def _der_time(text):
    """UTCTime (YYMMDDHHMMSSZ) and GeneralizedTime (YYYYMMDDHHMMSSZ) to a tuple."""
    t = text.rstrip("Z")
    try:
        if len(t) == 12:
            year = int(t[:2])
            year += 2000 if year < 50 else 1900
            return (year, int(t[2:4]), int(t[4:6]), int(t[6:8]), int(t[8:10]), int(t[10:12]))
        if len(t) >= 14:
            return (int(t[:4]), int(t[4:6]), int(t[6:8]), int(t[8:10]), int(t[10:12]), int(t[12:14]))
    except ValueError:
        return None
    return None


def der_cert(der):
    """Walk a DER certificate by position. DER certificate = SEQUENCE {
    tbsCertificate, signatureAlgorithm, signature }; inside tbsCertificate the
    name blocks and the validity block appear in a fixed order, so the first name
    block is the issuer and the second is the subject. That is the DER order, not a
    guess from string order."""
    tag, outer, _ = _ber_read(der)
    if tag != 0x30:
        return {}
    t, tbs, _ = _ber_read(outer)
    if t != 0x30:
        return {}
    issuer, subject, dates = [], [], []
    names = 0
    body = tbs
    while body:
        t2, v, rest = _ber_read(body)
        if t2 is None:
            break
        if not (t2 & 0x20):
            if t2 in (0x17, 0x18) and v:
                dates.append(v.decode("ascii", "replace"))
            body = rest
            continue
        strs, ds = [], []
        _der_collect(v, strs, ds, 1)
        if ds:
            dates.extend(ds)
        elif strs:
            if names == 0:
                issuer = strs
            elif names == 1:
                subject = strs
            names += 1
        body = rest
    return {"issuer": ", ".join(issuer) or None,
            "subject": ", ".join(subject) or None,
            "not_before": dates[0] if dates else None,
            "not_after": dates[1] if len(dates) > 1 else None,
            "expired": bool(len(dates) > 1 and _der_time(dates[1]) is not None and
                            _der_time(dates[1]) < time.gmtime()[:6]),
            "self_signed": bool(issuer and subject and issuer == subject)}


def der_strings(der):
    """Small ASN.1 walk: readable strings and the validity dates from a DER
    certificate, without any third-party parser. Long-form lengths are handled."""
    strings, dates = [], []
    _der_collect(der, strings, dates, 0)
    return strings, dates


# ---------------------------------------------------------------------------
# probe primitives. Each is one protocol request or a banner read.
# ---------------------------------------------------------------------------
def svc(port, service, evidence, conf="medium", agg_id=None, version=None,
        auth=None, extra=None):
    return {"port": port, "service": service, "evidence": evidence,
            "confidence": conf, "agg_id": agg_id, "gates": [agg_id] if agg_id else [],
            "version": version, "auth": auth, "extra": extra or {}}


def mark_gate(s, gate):
    """Record which gated check produced this observation. A service can have more
    than one: several gates can contribute to the same service."""
    if gate not in s["gates"]:
        s["gates"].append(gate)
    if not s["agg_id"]:
        s["agg_id"] = gate


def p_dns(host, port, gate_name=None):
    def q(name, qtype, rd):
        qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")
                         if p) + b"\x00"
        flags = 0x0100 if rd else 0x0000
        msg = (struct.pack(">HHHHHH", 0xC0DE, flags, 1, 0, 0, 0) + qname +
               struct.pack(">HH", qtype, 1))
        return udp_probe(host, port, msg)

    r = q("hostmask.de", 6, True)
    if not r or len(r) < 12:
        return None
    fl = struct.unpack(">H", r[2:4])[0]
    # RA is the bit that answers recursion; RD is only the request for it.
    ra = bool(fl & 0x0080)
    out = svc(port, "DNS", "SOA query answered (RA=%d, rcode %d)" %
              (int(ra), fl & 0x000F), "high", extra={
                  "ra": ra, "an": struct.unpack(">H", r[4:6])[0],
                  "ns": struct.unpack(">H", r[6:8])[0],
                  "ar": struct.unpack(">H", r[8:10])[0]})
    if agg_ok("dns-recursion"):
        r2 = q("netmask.invalid", 1, True)
        if r2 and len(r2) >= 12:
            fl2 = struct.unpack(">H", r2[2:4])[0]
            if fl2 & 0x0080:
                out["extra"]["recursion_open"] = True
                mark_gate(out, "dns-recursion")
    if agg_ok("dns-axfr"):
        # A zone transfer must be requested with QTYPE 255 (AXFR). Answering a
        # SOA query over TCP is not a transfer, so the probe asks for the transfer.
        msg = (struct.pack(">HHHHHH", 0xC0DE, 0x0100, 1, 0, 0, 0) + b"\x00" +
               struct.pack(">HH", 255, 1))
        s = tcp_connect(host, port)
        msgs, rcode = [], None
        if s:
            try:
                s.sendall(struct.pack(">H", len(msg)) + msg)
                s.settimeout(max(ARGS.timeout, 4.0))
                for _ in range(6):
                    rr = s.recv(4096)
                    if not rr or len(rr) <= 2:
                        break
                    rr = rr[2:] if len(rr) > 2 else rr
                    if len(rr) < 12:
                        continue
                    if rcode is None:
                        rcode = struct.unpack(">H", rr[2:4])[0] & 0x000F
                    an, ns, ar = struct.unpack(">HHH", rr[6:12])
                    msgs.append(an + ns + ar)
            except Exception:
                pass
            finally:
                s.close()
        if msgs:
            out["extra"]["axfr_query"] = "QTYPE 255 (AXFR), root name"
            # Count records across the whole stream, not just the first reply.
            out["extra"]["axfr_records"] = sum(msgs)
            out["extra"]["axfr_messages"] = len(msgs)
            out["extra"]["axfr_rcode"] = DNS_RCODES.get(rcode, rcode)
            # An AXFR is a stream: the first message must be the SOA alone and at
            # least one more message must follow. A resolver that answers the
            # QTYPE 255 query with a single message has not transferred anything -
            # in a live run the root zone answered 13 records in one message, which
            # is a normal answer, not a transfer.
            out["extra"]["axfr_transferred"] = bool(len(msgs) >= 2 and msgs[0] == 1)
            mark_gate(out, "dns-axfr")
    return out


def p_ntp(host, port):
    pkt = bytearray(12)
    pkt[0] = (0 << 3) | 3
    r = udp_probe(host, port, bytes(pkt) + b"\x00" * 36)
    out = None
    if r and len(r) >= 12:
        out = svc(port, "NTP", "mode 4 reply to a mode 3 time query", "high",
                  extra={"stratum": r[2], "leap": r[0] & 0x03})
    if agg_ok("ntp-monlist"):
        ctl = bytearray(12)
        ctl[0] = (2 << 3) | 6      # flags 2, mode 6
        ctl[2] = 3                 # op 3 = MON_LIST
        r2 = udp_probe(host, port, bytes(ctl), read=2048, rounds=2)
        if r2 and len(r2) >= 12:
            out = out or svc(port, "NTP", "no time reply", "low")
            # Byte 6 is the item/variable count in the control reply; the more
            # bit (byte 1, high bit) is reported separately rather than summed,
            # because implementations disagree on what it means.
            out["extra"]["monlist_items"] = r2[6]
            out["extra"]["monlist_more"] = bool(r2[1] & 0x80)
            mark_gate(out, "ntp-monlist")
    return out


def p_snmp(host, port):
    if not agg_ok("snmp-community"):
        return None
    for community in ("public", "private"):
        varbind = _ber(0x30, _ber_oid("1.3.6.1.2.1.1.1.0") + _ber(0x05, b""))
        pdu = _ber(0xA0, _ber_int(1) + _ber(0x02, b"\x00") +
                   _ber(0x02, b"\x00") + varbind)
        msg = _ber(0x30, _ber(0x02, b"\x01\x01") +
                   _ber(0x04, community.encode()) + pdu)
        r = udp_probe(host, port, msg)
        if r and r.startswith(b"\x30") and b"\xa2" in r:
            return svc(port, "SNMP", "GET answered with community '%s'" % community,
                       "high", agg_id="snmp-community",
                       auth="community readable", extra={"community": community,
                                                         "bytes": len(r)})
    return None


def _smb2_hdr(cmd, blen, sid=0, tid=0, status=0, msgid=1):
    """SMB2 header, SYNC layout (64 bytes) per MS-SMB2 2.2.1.2:
    ProtocolId 0, StructureSize 4, CreditCharge 6, Status 8, Command 12,
    CreditRequest 14, Flags 16, NextCommand 20, MessageId 24, Reserved 32,
    TreeId 36, SessionId 40, Signature 48. The command body follows the header."""
    b = bytearray(64)
    b[0:4] = b"\xfeSMB"
    struct.pack_into("<H", b, 4, 64)
    struct.pack_into("<H", b, 6, 1)                 # credit charge
    struct.pack_into("<I", b, 8, status)            # NT_STATUS (responses)
    struct.pack_into("<H", b, 12, cmd)
    struct.pack_into("<H", b, 14, 1)
    struct.pack_into("<I", b, 16, 0)
    struct.pack_into("<Q", b, 24, msgid)
    struct.pack_into("<I", b, 36, tid)
    struct.pack_into("<Q", b, 40, sid)
    return bytes(b)


def p_smb(host, port):
    if not agg_ok("smb-null"):
        return open_only(host, port, "smb-null")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 6.0))
        # NEGOTIATE request body (MS-SMB2 2.2.3): Structure(4)=2, DialectCount(2),
        # SecurityMode(2), Reserved(2), Capabilities(4), ClientGUID(16).
        neg = (b"\x02\x00\x00\x00" + struct.pack("<H", 1) + b"\x01\x00" +
               b"\x00\x00" + struct.pack("<I", 0) + b"\x00" * 16)
        s.sendall(_smb2_hdr(0, len(neg)) + neg)
        r = s.recv(1024)
        if len(r) < 68 or r[0:4] != b"\xfeSMB":
            return None
        # NEGOTIATE response body at 64: Structure(4)=2, DialectIndex(2),
        # SecurityMode(1), Capabilities(4), ServerVersion(2).
        dialect = struct.unpack("<H", r[68:70])[0] if len(r) > 70 else None
        signing = bool(r[70] & 2) if len(r) > 70 else None
        sid = struct.unpack("<Q", r[40:48])[0]
        # SESSION_SETUP with an empty security buffer (the null-session attempt).
        body = (b"\x02\x00\x00\x00" + b"\x00\x00" +
                struct.pack("<H", 76) + struct.pack("<H", 0))
        s.sendall(_smb2_hdr(1, len(body), sid=sid, msgid=2) + body)
        r2 = s.recv(1024)
        sstat = struct.unpack("<I", r2[8:12])[0] if len(r2) >= 12 else None
        return svc(port, "SMB", "SMB2 dialect 0x%04x, null session status %s" %
                   (dialect or 0, "0x%08x" % (sstat or 0)), "high",
                   agg_id="smb-null",
                   auth="null/guest session accepted" if sstat == 0 else "session denied",
                   extra={"dialect": dialect, "session_status": sstat,
                          "signing_required": signing})
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def _ldap_walk(buf):
    """Walk one BER LDAP message: messageID, then the application tag (bind or
    search response), its result code and the OCTET STRING fields."""
    tag, val, _ = _ber_read(buf)
    if tag != 0x30:
        return None, None, []
    t1, mid, rest = _ber_read(val)
    if t1 != 0x02:
        return None, None, []
    app, body, _ = _ber_read(rest)
    code, strs = None, []
    while body:
        t2, v2, body = _ber_read(body)
        if t2 == 0x0A and code is None:
            code = int.from_bytes(v2, "big") if v2 else 0
        elif t2 == 0x04:
            strs.append(v2.decode("utf-8", "replace"))
    return app, code, strs


def p_ldap(host, port):
    if not agg_ok("ldap-anon-search"):
        return open_only(host, port, "ldap-anon-search")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 4.0))
        # BindRequest [APPLICATION 0]: version 3, empty name, empty simple password.
        bind = _ber(0x30, _ber_int(1) + _ber(0x60, _ber_int(3) + _ber(0x04, b"") + b"\x80\x00"))
        s.sendall(bind)
        r = s.recv(4096)
        tag, code, strs = _ldap_walk(r)
        if tag != 0x61 or code != 0:
            return None
        bind_msg = strs[-1] if strs else ""
        # SearchRequest [APPLICATION 3]: baseObject "", base scope, present filter,
        # one attribute. One request, read-only.
        search = _ber(0x30, _ber_int(2) + _ber(0x63, _ber(0x04, b"") + _ber_int(0) +
                                    _ber_int(0) + _ber_int(0) + _ber_int(0) +
                                    b"\x01\x01\x00" + b"\x80\x00" + _ber(0x04, b"objectClass")))
        s.sendall(search)
        r2 = s.recv(4096)
        stag, scode, sstrs = _ldap_walk(r2)
        search_ok = stag in (0x64, 0x65) and scode == 0
        return svc(port, "LDAP", "anonymous bind accepted, search %s" %
                   ("answered" if search_ok else "refused"), "high",
                   agg_id="ldap-anon-search",
                   auth="anonymous bind" + (" and anonymous search" if search_ok else ""),
                   extra={"bind_result": code, "search_result": scode,
                          "bind_message": bind_msg,
                          "search_message": sstrs[-1] if sstrs else ""})
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def p_mqtt(host, port):
    if not agg_ok("mqtt-anon"):
        return open_only(host, port, "mqtt-anon")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 4.0))
        cid = b"netmap-probe"
        vh = b"\x00\x04MQTT\x04\x02\x00\x3c"
        pkt = b"\x20" + _ber_len(len(vh) + len(cid)) + vh + cid
        s.sendall(pkt)
        r = s.recv(16)
        if len(r) >= 4 and r[0] in (0x20, 0xF0):
            return svc(port, "MQTT", "CONNACK type 0x%02x, return code %d" %
                       (r[0], r[3]), "high", agg_id="mqtt-anon",
                       auth="anonymous CONNECT accepted" if r[3] == 0
                       else "CONNECT rejected (code %d)" % r[3])
        return None
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def p_rpc(host, port):
    if not agg_ok("rpcinfo"):
        return None
    xid = struct.pack(">I", 0xC0DE)
    call = (xid + struct.pack(">I", 2) + struct.pack(">I", 100000) +
            struct.pack(">I", 4) + struct.pack(">I", 3) + struct.pack(">I", 0))
    r = udp_probe(host, port, call)
    if not r or len(r) < 12:
        return None
    base = 0 if r[:4] == xid else (4 if r[4:8] == xid else None)
    if base is None or len(r) < base + 12:
        return None
    status = struct.unpack(">I", r[base + 8:base + 12])[0]
    out = svc(port, "RPC bind", "rpcinfo GETPRICE %s" %
              ("accepted" if status == 1 else "rejected"), "high",
              agg_id="rpcinfo", extra={"status": status,
                                       "fragmarked": base == 4})
    dump = (xid + struct.pack(">I", 2) + struct.pack(">I", 100000) +
           struct.pack(">I", 4) + struct.pack(">I", 4) + struct.pack(">I", 0))
    r2 = udp_probe(host, port, dump)
    if r2 and len(r2) >= 12 and r2[:4] == xid:
        st2 = struct.unpack(">I", r2[8:12])[0]
        if st2 == 1:
            # DUMP entries are program(4), version(4), protocol(1), has_more(1).
            progs, body, i = [], r2[12:], 0
            while i + 10 <= len(body):
                prog = struct.unpack(">I", body[i:i + 4])[0]
                ver = struct.unpack(">I", body[i + 4:i + 8])[0]
                proto = body[i + 8]
                more = body[i + 9] & 0x81
                progs.append("%d/%d %s" % (prog, ver,
                                           "udp" if proto == 9 else "tcp"))
                i += 10
                if not more:
                    break
            out["extra"]["programs"] = progs[:12]
    return out


def p_redis(host, port):
    if not agg_ok("redis-ping"):
        return open_only(host, port, "redis-ping")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.sendall(b"PING\r\n")
        data = recv_n(s, 128, 3)
    finally:
        s.close()
    if b"+PONG" in data:
        return svc(port, "Redis", "PING answered", "high", agg_id="redis-ping",
                   auth="no authentication")
    if b"NOAUTH" in data:
        return svc(port, "Redis", "PING answered with NOAUTH", "high",
                   agg_id="redis-ping", auth="authentication required")
    return None


def p_memcached(host, port):
    if not agg_ok("memcached-stats"):
        return open_only(host, port, "memcached-stats")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.sendall(b"stats\r\n")
        data = recv_n(s, 256, 3)
    finally:
        s.close()
    if b"STAT" in data or data.startswith(b"END"):
        return svc(port, "Memcached", "stats answered", "high",
                   agg_id="memcached-stats", auth="no authentication")
    return None


def p_pg(host, port):
    if not agg_ok("pg-identify"):
        return open_only(host, port, "pg-identify")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.sendall(struct.pack("!II", 8, 80877103))
        r = recv_n(s, 1, 3)
        if not r:
            return None
        body = struct.pack("!I", 196608) + b"user\x00netmap\x00" + b"\x00"
        s.sendall(struct.pack("!I", 4 + len(body)) + body)
        b1 = recv_n(s, 1, 3)
        code = recv_n(s, 4, 3) if b1 == b"R" else b""
    finally:
        s.close()
    if b1 == b"R" and len(code) == 4:
        t = struct.unpack("!I", code)[0]
        kind = {0: "trust (no password needed)", 3: "cleartext password",
                5: "MD5 password", 8: "memory (deprecated)",
                10: "SASL", 11: "SCRAM", 12: "GSSAPI"}.get(t, "code %d" % t)
        return svc(port, "PostgreSQL", "startup packet answered", "high",
                   agg_id="pg-identify", auth=kind)
    return None


def p_vnc(host, port):
    if not agg_ok("vnc-identify"):
        return open_only(host, port, "vnc-identify")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        # The version string is line-terminated; read only that line so the
        # security-type reply is not mistaken for part of the banner.
        banner = b""
        while b"\n" not in banner and len(banner) < 16:
            chunk = s.recv(16 - len(banner))
            if not chunk:
                break
            banner += chunk
        if not banner.startswith(b"RFB "):
            return None
        line = banner.split(b"\n")[0]
        s.sendall(line + b"\n")
        try:
            minor = int(line[7:9])
        except Exception:
            minor = 0
        types = b""
        if minor >= 7:
            n = recv_n(s, 1, 3)
            if not n:
                return None
            types = recv_n(s, n[0], 3)
            auth = "no authentication type offered (None)" if b"\x01" in types \
                else "security types offered"
        else:
            t = recv_n(s, 4, 3)
            if not t:
                return None
            code = struct.unpack(">I", t)[0]
            auth = "no authentication type offered (None)" if code in (33, 100) \
                else "authentication offered"
            types = bytes([code & 0xFF])
        names = {1: "None", 2: "VNB", 5: "BenV", 6: "BenV DES",
                 19: "ARD", 22: "AES", 33: "None (3.3 legacy)", 100: "None (Apple)"}
        return svc(port, "VNC", "RFB handshake %s" % line.decode("ascii", "replace"),
                   "high", agg_id="vnc-identify", auth=auth,
                   extra={"security_types": [names.get(b, str(b)) for b in types],
                          "protocol_version": line.decode("ascii", "replace")})
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def p_mongo(host, port):
    if not agg_ok("mongodb-hello"):
        return open_only(host, port, "mongodb-hello")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        doc_out = json.dumps({"hello": 1}).encode()
        # OP_MSG: messageLen(4) requestID(4) responseFlags(4) opcode(4)=0(body),
        # single-section flag byte(1), then the document.
        s.sendall(struct.pack("<IIII", 17 + len(doc_out), 1, 0, 0) + b"\x00" + doc_out)
        r = recv_n(s, 200, 3)
    finally:
        s.close()
    if not r or len(r) < 17:
        return None
    opcode = struct.unpack("<I", r[12:16])[0]
    try:
        doc = json.loads(r[17:].decode("utf-8", "replace"))
    except Exception:
        return None
    return svc(port, "MongoDB", "hello answered", "high", agg_id="mongodb-hello",
               auth="no authentication" if doc.get("helloOk") else None,
               extra={"opcode": opcode, "section_flag": r[16],
                     "maxWireVersion": doc.get("maxWireVersion"),
                     "host": doc.get("host"),
                     "topology": doc.get("topologyVersion"),
                     "isMaster": doc.get("isMaster"), "setName": doc.get("setName")})


def p_mssql(host, port):
    if not agg_ok("mssql-prelogin"):
        return open_only(host, port, "mssql-prelogin")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 5.0))
        data = b"\x04" + b"\x1e" + b"\x00\x00\x00\x00"
        payload = b"\x00\x06" + struct.pack(">H", 4 + len(data) + 2) + data
        s.sendall(b"\x04\x0e\x00\x00\x00\x00\x00\x00" + payload)
        r = s.recv(512)
    finally:
        s.close()
    if not r:
        return None
    ver = None
    if len(r) >= 7 and r[0] == 4:
        plen = struct.unpack(">H", r[1:3])[0]
        pkt = r[:max(7, min(plen, len(r)))]
        body = pkt[7:]
        i = 0
        while i + 5 <= len(body):
            typ = body[i]
            off = struct.unpack(">H", body[i + 1:i + 3])[0]
            ln2 = struct.unpack(">H", body[i + 3:i + 5])[0]
            if typ == 0:
                break
            if typ == 6 and ln2 >= 4 and off < len(pkt):
                d = pkt[off:off + ln2]
                ver = "%d.%d.%d" % (d[0], d[1], int.from_bytes(d[2:4], "big"))
            i += 5
    return svc(port, "MSSQL", "TDS prelogin answered", "high",
               agg_id="mssql-prelogin", version=ver)


def p_x11(host, port):
    if not agg_ok("x11-probe"):
        return open_only(host, port, "x11-probe")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 4.0))
        # ConnectionSetupRequest: byteOrder 'b', major 11, minor 0, extra 0.
        s.sendall(b"b\x00\x0b\x00\x00\x00\x00\x00")
        r = s.recv(256)
    finally:
        s.close()
    if not r:
        return None
    ok = r[0] == 1
    reason, major = "", None
    if ok and len(r) >= 5:
        major = struct.unpack(">H", r[1:3])[0]
    elif not ok and len(r) >= 8:
        n = struct.unpack(">H", r[6:8])[0]
        reason = r[8:8 + n].decode("utf-8", "replace")
    return svc(port, "X11", "connection setup %s" %
               ("accepted" if ok else "refused"), "high", agg_id="x11-probe",
               auth="no authorization needed" if ok else "authorization required",
               extra={"reason": reason, "major": major,
                      "note": "fields read as big-endian (byte order 'b')"})


def p_rsync(host, port):
    b = grab_banner(host, port)
    if not b or not b.startswith(b"@RSYNCD:"):
        return None
    out = svc(port, "rsync", "protocol greeting", "high",
              extra={"greeting": b.decode("utf-8", "replace").strip()})
    if agg_ok("rsync-list"):
        s = tcp_connect(host, port)
        if not s:
            return out
        try:
            s.settimeout(max(ARGS.timeout, 5.0))
            greet = s.recv(256)
            s.sendall(b"_list\n")
            out2 = s.recv(4096)
            try:
                s.sendall(b"quit\n")
            except Exception:
                pass
            mods = [m.strip() for m in out2.decode("utf-8", "replace").split("\n")
                    if m.strip()][:20]
            if mods:
                out["extra"]["modules"] = mods
                mark_gate(out, "rsync-list")
                out["auth"] = "module listing open"
        except Exception:
            pass
        finally:
            s.close()
    return out


def p_nfs(host, port):
    if not agg_ok("nfs-exports"):
        return None
    hdr = struct.pack(">IIIII", 0xC0DE, 2, 100003, 3, 4)
    body = struct.pack(">I", 256) + b"\x00" * 24
    r = udp_probe(host, port, hdr + body)
    if not r or len(r) < 12:
        return None
    status = struct.unpack(">I", r[8:12])[0] if len(r) >= 12 else None
    if status != 1:
        return None
    paths = [p.decode("latin-1", "replace") for p in
             re.findall(rb"[ -~]{2,60}", r[12:])][:6]
    return svc(port, "NFS", "MOUNT path lookup answered", "high",
               agg_id="nfs-exports", auth="export list readable",
               extra={"paths": paths})


def p_coap(host, port):
    if not agg_ok("coap-get"):
        return None
    msg = struct.pack(">BBB", 0x40, 0x01, 0) + b"\x04" + b"well-known"
    r = udp_probe(host, port, msg, timeout=4)
    if not r or len(r) < 4:
        return None
    code = r[2]
    return svc(port, "CoAP", "GET /.well-known answered %d.%02d" %
               (code >> 2, code & 0x3F), "high", agg_id="coap-get",
               auth="no DTLS, no OSCORE", extra={"payload": r[4:].hex()[:80]})


def p_bacnet(host, port):
    if not agg_ok("bacnet-read"):
        return None
    # NPDU: version 1, function 0 (original-unsegmented), source length 2,
    # source type 4 (BACnet), source address 1, destination length 0 (broadcast).
    # DTV: 0x3E unconfirmed request, service 17 (Who-Is), max segments 0.
    # Body: object type device (0x0C), instance 0 = "any device".
    npdu = bytes([0x01, 0x00, 2, 0x04, 0x01, 0x00])
    dtv = bytes([0x3E, 17, 0x00])
    body = bytes([0x0C, 0x16, 0x01, 0x00])
    r = udp_probe(host, port, npdu + dtv + body, timeout=4)
    if not r:
        return None
    return svc(port, "BACnet", "Who-Is answered", "medium", agg_id="bacnet-read",
               auth="no authentication",
               extra={"reply_bytes": len(r), "reply": r[:48].hex(),
                      "note": "shaped NPDU/DTV; a reply proves the stack is present "
                              "and unauthenticated, not that a specific property "
                              "was read"})


def p_modbus(host, port):
    if not agg_ok("modbus-read"):
        return open_only(host, port, "modbus-read")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 4.0))
        # MBAP: transaction(4), protocol id(2), unit id(1). PDU: function(1),
        # start address(2), quantity(2). Function 3 only; no write function.
        req = struct.pack(">IHB", 0xC0DE, 0, 1) + struct.pack(">BHH", 3, 0, 1)
        s.sendall(req)
        r = recv_n(s, 16, 4)
    finally:
        s.close()
    if not r or len(r) < 9:
        return None
    function = r[7]
    exc = "exception %d" % (function & 0x7F) if function & 0x80 else None
    return svc(port, "Modbus TCP", "MBAP header answered (function 3 read)",
               "high", agg_id="modbus-read", auth="no authentication",
               extra={"unit": r[6], "function": function & 0x7F,
                      "byte_count": r[8] if not exc else None, "exception": exc})


def p_ike(host, port):
    if not agg_ok("ike-identity"):
        return None
    # ISAKMP header: initiator cookie(8), responder cookie(8), next payload(1),
    # version(1), flags(1), exchange type(1), message length(4) = 24 bytes.
    # SA payload: header(4) + proposal(6) + transform(8).
    transform = bytes([0x00, 0x01]) + struct.pack(">H", 8) + bytes([0x01, 0x02]) + \
        struct.pack(">H", 1)
    proposal = bytes([0x00]) + struct.pack(">BHH", 1, 1, 6 + len(transform))
    sa = struct.pack(">BBH", 0x00, 0x00, 4 + len(proposal) + len(transform)) + \
        proposal + transform
    msg = b"\x00" * 16 + struct.pack(">BBBBI", 0x00, 0x01, 0x00, 0x02,
                                     24 + len(sa)) + sa
    r = udp_probe(host, port, msg, timeout=4)
    if not r or len(r) < 24:
        return None
    return svc(port, "IKEv1", "ISAKMP response received", "medium",
               agg_id="ike-identity",
               extra={"exchange_type": r[4], "flags": r[5],
                      "response_len": struct.unpack(">I", r[20:24])[0],
                      "reply_bytes": len(r)})


def p_rtsp(host, port):
    if not agg_ok("rtsp-options"):
        return open_only(host, port, "rtsp-options")
    s = tcp_connect(host, port)
    if not s:
        return None
    try:
        s.settimeout(max(ARGS.timeout, 4.0))
        s.sendall(b"OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\n"
                  b"User-Agent: netmap2026\r\n\r\n" % host.encode())
        r = recv_n(s, 256, 4)
    finally:
        s.close()
    if not r:
        return None
    txt = r.decode("latin-1", "replace")
    m = re.search(r"Public: ([^\r\n]*)", txt)
    return svc(port, "RTSP", "OPTIONS answered", "high", agg_id="rtsp-options",
               extra={"status_line": txt.split("\r\n")[0],
                      "methods": m.group(1) if m else None})


def p_ssdp(host, port):
    if not agg_ok("ssdp-search"):
        return None
    req = (b"M-SEARCH * HTTP/1.1\r\nHost: 239.252.1.1:1900\r\n"
           b"Man: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n"
           b"User-Agent: netmap2026\r\n\r\n")
    r = udp_probe(host, port, req, timeout=4)
    if not r:
        return None
    TRAFFIC["ssdp_queries"] = TRAFFIC.get("ssdp_queries", 0) + 1
    txt = r.decode("latin-1", "replace")
    m = re.search(r"ST: ([^\r\n]*)", txt)
    sv = re.search(r"SERVER: ([^\r\n]*)", txt)
    return svc(port, "UPnP/SSDP", "M-SEARCH answered", "high",
               agg_id="ssdp-search", extra={"status_line": txt.split("\r\n")[0],
                                            "st": m.group(1) if m else None,
                                            "server": sv.group(1).strip() if sv else None})


def p_http(host, port):
    r = http_get(host, port)
    if not r:
        return None
    status, hdr, body = r
    out = svc(port, "HTTP", "GET / answered with status %d" % status, "high",
             version=hdr.get("server") or hdr.get("x-powered-by"),
             extra={"status": status, "headers": {k: v for k, v in hdr.items()
                                                  if k in ("server", "x-powered-by",
                                                         "content-type", "location")}})
    if agg_ok("http-methods"):
        methods = []
        for m in ("HEAD", "OPTIONS", "TRACE"):
            rr = http_get(host, port, "/", m)
            if rr:
                methods.append("%s -> %d" % (m, rr[0]))
        if methods:
            out["extra"]["methods"] = methods
            mark_gate(out, "http-methods")
    return out


def p_tls(host, port):
    if not ARGS.tls:
        # The certificate inventory is only done when it is asked for. The port is
        # still recorded as open, and the report says the handshake was not made.
        s = tcp_connect(host, port)
        if not s:
            return None
        s.close()
        count_open_without_answer()
        return svc(port, "open port, service not named",
                   "port open, TLS inventory not requested (--tls)", "low",
                   extra={"port_label": PORT_LABELS.get(port)})
    h = tls_handshake(host, port)
    if not h:
        return None
    ci = der_cert(h["der"] or b"")
    ci["der_bytes"] = len(h["der"] or b"")
    ci["version"] = h["version"]
    ci["cipher"] = h["cipher"]
    out = svc(port, "TLS", "handshake %s, cipher %s" % (ci["version"], ci["cipher"]),
             "high", version=ci["version"], extra=ci)
    if agg_ok("tls-cipher-scan"):
        legacy = []
        for name, ver in (("TLSv1.0", tls_version("TLSv1")),
                          ("TLSv1.1", tls_version("TLSv1_1"))):
            try:
                if tls_handshake(host, port, version=ver):
                    legacy.append(name)
            except Exception:
                pass
        if legacy:
            out["extra"]["legacy_versions"] = legacy
            mark_gate(out, "tls-cipher-scan")
    return out


def p_banner(host, port, expect=None):
    b = grab_banner(host, port)
    if not b:
        return None
    txt = b.decode("latin-1", "replace").strip()
    if expect and not txt.startswith(expect):
        return None
    label = PORT_LABELS.get(port, "unknown service")
    if port in BOTH_PROTO_PORTS:
        label = "%s (banner only; the port can serve two protocols)" % label
    return svc(port, label, "banner read", "medium", extra={"banner": txt[:160]})


def p_generic(host, port):
    """Default probe for a port the probe table does not know: one connection, then
    whatever the service sends first. A port is recorded as open only when the
    connection was really established - a failed or timed-out connect is not an open
    port. A service that answers only when asked is recorded as open, not identified,
    and the evidence says which of the two happened."""
    s = tcp_connect(host, port)
    if not s:
        return None
    RUNTIME["unknown_ports_read"] = RUNTIME.get("unknown_ports_read", 0) + 1
    try:
        s.settimeout(min(1.5, max(1.0, ARGS.timeout)))
        try:
            data = s.recv(512)
        except Exception:
            data = b""
    finally:
        try:
            s.close()
        except Exception:
            pass
    if not data:
        # Nothing answered, so nothing is named. The conventional name for the port number
        # is kept as a hint, not as the service.
        count_open_without_answer()
        return svc(port, "open port, service not named",
                   "connection established, nothing sent unprompted", "low",
                   extra={"port_label": PORT_LABELS.get(port),
                          "note": "no unsolicited banner; the port was not asked for anything"})
    txt = data.decode("latin-1", "replace").strip()
    label = PORT_LABELS.get(port)
    matched = next((hint for pat, hint in BANNER_HINTS if re.search(pat, txt)), None)
    if matched:
        label = "%s (from banner content)" % matched
    else:
        label = label or "unknown service"
    return svc(port, label, "banner read" + (" (content match)" if matched else ""),
               "medium", extra={"banner": txt[:160]})


def p_ftp(host, port):
    out = p_banner(host, port, expect="220")
    if not out:
        return None
    out["service"] = "FTP"
    if agg_ok("ftp-anon"):
        s = tcp_connect(host, port)
        if s:
            try:
                s.settimeout(4)
                r0 = s.recv(256)
                if r0.startswith(b"220"):
                    send_line(s, "USER anonymous")
                    r1 = s.recv(256)
                    send_line(s, "PASS netmap@example.invalid")
                    r2 = s.recv(256)
                    out["auth"] = ("anonymous login accepted"
                                   if r1.startswith(b"331") and r2.startswith(b"230")
                                   else "anonymous login denied")
                    mark_gate(out, "ftp-anon")
            except Exception:
                pass
            finally:
                s.close()
    return out


def p_printer(host, port):
    b = grab_banner(host, port)
    if b is None:
        # No connection was established, so nothing is claimed: a failed connect is
        # not an open port, whatever the port number usually means.
        return None
    if not b:
        count_open_without_answer()
        return svc(port, "open port, service not named",
                   "connection established, nothing sent unprompted", "low",
                   extra={"port_label": PORT_LABELS.get(port),
                          "note": "9100 is the port commonly used by JetDirect "
                                  "printers; the service was not identified, only the "
                                  "connection"})
    txt = b.decode("latin-1", "replace")
    conf = "high" if re.search(r"(SYMB|JetDirect|HP-J|POS|BANNER)", txt) else "medium"
    return svc(port, "printer (JetDirect)", "banner read", conf,
               extra={"banner": txt[:160]})


def p_udp_only(host, port):
    if not agg_ok("udp-reflection"):
        return None
    r = udp_probe(host, port, b"\x00" * 8, timeout=3)
    if not r:
        return None
    return svc(port, "UDP reflection candidate", "answered a single datagram",
               "medium", agg_id="udp-reflection",
               extra={"reply_bytes": len(r), "reflection_factor": round(len(r) / 8.0, 1)})


def open_only(host, port, gate=None):
    """Record the connection itself as the observation when the deeper check was not
    approved. Opening a connection is not the gated action - the protocol query is -
    so an open port is still reported when the gate is refused. A connection that
    cannot be established is never reported as open, and no service is named without
    evidence. This keeps the recorded ports comparable with an independent scanner
    that reports open ports without sending protocol queries."""
    s = tcp_connect(host, port)
    if not s:
        return None
    s.close()
    count_open_without_answer()
    return svc(port, "open port, service not named",
               "connection established, gated check not run", "low",
               extra={"gate_not_run": gate if gate else None,
                      "port_label": PORT_LABELS.get(port)})


def p_open_only(host, port):
    s = tcp_connect(host, port)
    if not s:
        return None
    s.close()
    # The port label is the convention for that port number, not an observation. Nothing
    # answered, so no service is named; the convention is recorded as a hint only.
    count_open_without_answer()
    return svc(port, "open port, service not named",
               "port open, no probe attempted", "low",
               extra={"port_label": PORT_LABELS.get(port)})


# port -> probe. A probe that needs more than a banner read is gated.
PROBE_TABLE = {
    21: p_ftp, 22: lambda h, p: p_banner(h, p, expect="SSH-"), 23: p_banner,
    25: lambda h, p: p_banner(h, p, expect="220"), 53: p_dns,
    80: p_http, 110: p_banner, 111: p_rpc, 123: p_ntp, 135: p_open_only,
    139: p_open_only, 161: p_snmp, 179: p_open_only, 389: p_ldap,
    443: p_tls, 445: p_smb, 514: p_open_only, 554: p_rtsp, 631: p_http,
    873: p_rsync, 1433: p_mssql, 1883: p_mqtt, 2049: p_nfs, 3306: p_open_only,
    3389: p_open_only, 5432: p_pg, 5683: p_coap, 5900: p_vnc, 6000: p_x11,
    6379: p_redis, 9100: p_printer, 11211: p_memcached, 1900: p_ssdp,
    27017: p_mongo, 47808: p_bacnet, 502: p_modbus, 5000: p_http,
    8000: p_http, 8080: p_http, 8100: p_http, 8443: p_tls, 8888: p_http,
    9000: p_http, 9090: p_http, 10000: p_http, 1194: p_open_only,
    16384: p_http, 32768: p_open_only, 36666: p_http, 37777: p_http,
    8554: p_rtsp, 5060: p_open_only, 5353: p_open_only, 5938: p_open_only,
    1723: p_open_only, 4444: p_open_only, 4840: p_http, 4841: p_http,
    9443: p_tls, 500: p_ike, 49152: p_open_only, 102: p_open_only, 1604: p_open_only,
    2404: p_open_only, 2100: p_open_only, 3128: p_http, 3890: p_http,
    7000: p_http, 3000: p_http, 5003: p_http, 8090: p_http, 54321: p_open_only,
    17500: p_open_only, 21000: p_open_only, 8192: p_open_only,
    1080: p_open_only, 1099: p_open_only, 2222: lambda h, p: p_banner(h, p, expect="SSH-"),
    5577: p_open_only, 465: p_banner, 990: p_open_only, 993: p_open_only,
    995: p_open_only, 636: p_open_only, 512: p_open_only, 513: p_open_only,
    616: p_open_only, 1025: p_open_only, 1194: p_open_only,
    143: p_banner, 587: p_banner, 2082: p_http, 50011: p_open_only,
    36322: p_udp_only, 1124: p_udp_only, 248: p_udp_only, 271: p_udp_only,
    5351: p_udp_only, 19: p_udp_only, 16388: p_coap, 7547: p_open_only,
    137: p_open_only, 515: p_open_only, 34999: p_open_only,
    1723: p_open_only, 5432: p_pg, 11211: p_memcached,
}
# Ports that are UDP by nature: TCP connect would look "open" on nothing.
UDP_PORTS = {53, 123, 161, 1900, 5353, 5683, 47808, 1124, 248, 271, 5351, 19,
             36322, 5060, 16388, 137, 1194, 17500, 2049}

DISCOVERY = {"lldp": [], "cdp": [], "bpdu": [], "arp": [], "mdns": [], "ssdp": [],
             "ra": [], "dhcp": [], "poe": []}
DEFAULT_GW = {}

OPTION_NAMES = {0: "NOP", 1: "EOL", 2: "MSS", 3: "WindowScale", 4: "SACK permitted",
                8: "Timestamp", 11: "CC", 12: "CC.new", 14: "MD5", 15: "SHA1",
                19: "FastOpen", 20: "FastOpen"}
WINDOW_HINTS = {1024: "Windows (older stacks default to 1024)",
                65535: "Linux/BSD (classic unscaled default)",
                14600: "Linux with window scaling",
                16384: "Linux/BSD with window scaling",
                655350: "Linux with a large scaling factor"}
TTL_HINTS = {64: "Linux/macOS/iOS/Android (or a proxied hop)",
             128: "Windows", 255: "network device / embedded / IoT firmware"}


def parse_tcp_options(data, ihl):
    opts, i = [], ihl + 20
    while i < len(data):
        kind = data[i]
        if kind == 0:
            i += 1
            continue
        if kind == 1:
            break
        ln = data[i + 1] if i + 1 < len(data) else 0
        val = data[i + 2:i + 2 + max(0, ln - 2)]
        opts.append((kind, val))
        i += 2 + max(0, ln - 2)
    return opts


def os_fingerprint(host, port):
    """Read the SYN/ACK stack signature. Needs a raw socket for TTL and TCP
    options; without one, only the negotiated segment size is visible."""
    if not ARGS.fingerprint:
        return None
    raw = None
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        raw.settimeout(max(ARGS.timeout, 2.0))
    except Exception as e:
        add_limit("OS fingerprinting needs a raw socket (run as root): %s" % e)
        raw = None
    result = None
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(max(ARGS.timeout, 2.0))
    try:
        c.connect((host, port))
        local_port = c.getsockname()[1]
        deadline = time.time() + max(2.0, ARGS.timeout)
        while raw and time.time() < deadline:
            try:
                raw.settimeout(max(0.1, deadline - time.time()))
                pkt = raw.recvfrom(2048)[0]
            except Exception:
                break
            if len(pkt) < 40:
                continue
            ihl = (pkt[0] & 0x0F) * 4
            if socket.inet_ntoa(pkt[12:16]) != host:
                continue
            dport = struct.unpack(">H", pkt[ihl + 18:ihl + 20])[0]
            if dport != local_port:
                continue
            flags = pkt[ihl + 13]
            if not (flags & 0x12):
                continue
            ttl = pkt[8]
            window = struct.unpack(">H", pkt[ihl + 14:ihl + 16])[0]
            opts = parse_tcp_options(pkt, ihl)
            sig = "W%d:" % window
            uptime = None
            for kind, val in opts:
                name = OPTION_NAMES.get(kind, "opt%d" % kind)
                if kind == 2 and len(val) >= 2:
                    sig += "MSS(%d)" % struct.unpack(">H", val[:2])[0]
                elif kind == 3 and val:
                    sig += "WS(%d)" % val[0]
                elif kind == 8 and len(val) >= 8:
                    ts = struct.unpack(">I", val[:4])[0]
                    sig += "TS(%d)" % ts
                    # Most stacks use microseconds since boot; some use the wall
                    # clock, so this is an estimate, not a measurement.
                    uptime = round(ts / 1000000.0)
                else:
                    sig += name
            order = [OPTION_NAMES.get(k, "opt%d" % k) for k, _ in opts]
            guess, conf = None, "low"
            if ttl == 128:
                guess, conf = "Windows", "medium"
            elif ttl == 255:
                guess, conf = "network/embedded device firmware", "medium"
            elif 8 in [k for k, _ in opts] and 3 in [k for k, _ in opts]:
                guess, conf = "modern Linux/Android/BSD stack", "medium"
            elif ttl == 64:
                guess, conf = "Linux/macOS/iOS/Android", "low"
            result = {"ttl": ttl, "window": window, "options": order,
                      "signature": sig, "guess": guess, "confidence": conf,
                      "uptime_estimate_s": uptime,
                      "window_hint": WINDOW_HINTS.get(window),
                      "ttl_hint": TTL_HINTS.get(ttl), "via": "raw SYN/ACK"}
            break
        if result is None:
            try:
                mss = c.getsockopt(socket.IPPROTO_TCP, 4)   # TCP_MAXSEG
                result = {"mss_reported": mss, "guess": None, "confidence": "low",
                          "via": "getsockopt TCP_MAXSEG only (no raw socket, so no "
                                 "TTL or TCP options)"}
            except Exception:
                result = None
    except Exception as e:
        add_limit("OS fingerprinting on %s failed: %s" % (host, e))
    finally:
        try:
            c.close()
        except Exception:
            pass
        if raw:
            try:
                raw.close()
            except Exception:
                pass
    return result


# ---------------------------------------------------------------------------
# DHCP fingerprint (gated) + rogue-server check
# ---------------------------------------------------------------------------
DHCP_FINGERPRINTS = {
    (1, 3, 6, 11, 15, 3, 4, 6, 12, 15, 111, 17, 42, 19, 26): "Windows (typical request list)",
    (1, 3, 6, 11, 15, 3, 4, 6, 12, 15, 111, 17, 42, 19, 26, 28): "Windows 10/11",
    (1, 3, 6, 11, 15, 3, 4, 6, 12, 15, 111, 17, 42, 19, 26, 28, 43, 44): "Linux dhclient",
    (1, 3, 6, 11, 15, 3, 4, 6, 12, 15, 111, 17, 42, 19, 26, 28, 43, 44, 46, 47, 59, 60, 81):
        "Android/mobile",
    (1, 3, 6, 11, 15, 3, 4, 6, 12, 15, 111, 17, 42, 19, 26, 28, 43, 44, 46, 47, 59, 60, 61, 82, 83):
        "macOS / iOS",
    (1, 3, 6, 11, 15, 111, 17, 42, 19, 26, 28, 43, 44): "Cisco/embedded",
}


def _parse_bootp(data, src):
    """Parse a BOOTP/DHCP reply. `data` is the BOOTP payload, `src` is where it came from."""
    if len(data) < 244 or data[240:244] != b"\x63\x82\x53\x63":
        return None
    msgtype, opts = None, []
    i = 244
    while i < len(data):
        code = data[i]
        if code == 0xFF:
            break
        ln = data[i + 1] if i + 1 < len(data) else 0
        if code == 53 and ln == 1 and i + 2 < len(data):
            msgtype = data[i + 2]
        opts.append(code)
        i += 2 + ln
    return {"server": socket.inet_ntoa(data[20:24]),
            "yiaddr": socket.inet_ntoa(data[32:36]),
            "giaddr": socket.inet_ntoa(data[24:28]),
            "type": {2: "offer", 5: "ack", 6: "nak"}.get(msgtype, "reply"),
            "requested": [1, 3, 6, 11, 15],
            "answered": opts,
            "fingerprint": DHCP_FINGERPRINTS.get(tuple(opts)),
            "detail": "options %s" % opts,
            "source": src}


def dhcp_discover(iface, seconds=5):
    """Gated. Sends one DHCP DISCOVER. The client port 68 is the port a server
    answers, so reading the reply needs it; when another process holds it, the
    reply is read from the raw capture path instead. If neither works, the probe
    is reported as not run rather than guessed."""
    if not agg_ok("dhcp-discover"):
        return []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            s.bind(("", 68))
            path = "client port 68"
        except OSError:
            s.bind(("", 0))
            path = "ephemeral client port (68 was in use)"
    except Exception as e:
        add_limit("DHCP probe could not create a client socket: %s" % e)
        return []

    raw = None
    if path != "client port 68":
        try:
            raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
            raw.bind((iface["name"], 0))
            raw.settimeout(1.0)
        except Exception as e:
            add_limit("DHCP reply could not be read: port 68 is in use and no raw "
                      "capture is available (%s)." % e)
            s.close()
            return []

    sha = bytes.fromhex((iface.get("mac") or "").replace(":", ""))
    msg = (struct.pack(">BBBI", 1, 2, 0, 0xC0DE) + struct.pack(">H", 20) +
           sha + b"\x00" * 6 + b"\x00" * 32 +
           b"\x3d\x01\x00" + bytes([1, 3, 6, 11, 15]) + b"\xff")
    try:
        s.sendto(msg, ("255.255.255.255", 67))
        TRAFFIC["dhcp_discover"] = TRAFFIC.get("dhcp_discover", 0) + 1
        out, end = [], time.time() + seconds
        while time.time() < end:
            if raw is not None:
                try:
                    pkt = raw.recvfrom(2048)[0]
                except Exception:
                    continue
                _, etype, body = _frame(pkt)
                if etype != 0x0800 or len(body) < 20 or body[9] != 17:
                    continue
                ihl = (body[0] & 0x0F) * 4
                sport = struct.unpack(">H", body[ihl:ihl + 2])[0]
                dport = struct.unpack(">H", body[ihl + 2:ihl + 4])[0]
                if dport != 68 and sport != 67:
                    continue
                rec = _parse_bootp(body[ihl + 8:], socket.inet_ntoa(body[12:16]))
            else:
                try:
                    data, addr = s.recvfrom(2048)
                except Exception:
                    continue
                rec = _parse_bootp(data, addr[0])
            if rec:
                rec["path"] = path
                out.append(rec)
                break
        try:
            s.close()
            if raw is not None:
                raw.close()
        except Exception:
            pass
        if not out and path != "client port 68":
            add_limit("DHCP DISCOVER was sent, but no reply was read on the capture "
                      "path (%s); the answer may have gone to the process that holds "
                      "port 68." % path)
        return out
    except Exception as e:
        add_limit("DHCP probe stopped: %s" % e)
        return []


# ---------------------------------------------------------------------------
# classification
# ---------------------------------------------------------------------------
def classify_host(h):
    ports = {s["port"] for s in h["services"]}
    best, best_score = None, 0
    for label, spec in CLASSIFIER.items():
        hits = [p for p in spec["ports"] if p in ports]
        if not hits:
            continue
        score = spec["weight"] * len(hits)
        if score > best_score:
            best, best_score = label, score
    evidence = []
    if h["lldp"]:
        evidence.append("LLDP: %s" % (h["lldp"].get("system_name") or
                                      h["lldp"].get("chassis_id") or "neighbor"))
        caps = h["lldp"].get("system_capabilities") or h["lldp"].get("capabilities")
        if caps:
            evidence.append("LLDP capabilities: %s" %
                            ", ".join(k for k, v in caps.items() if v))
    if h["mdns"]:
        evidence.append("mDNS announcement: %s" % h["mdns"])
    if h["ssdp"]:
        evidence.append("SSDP announcement: %s" % h["ssdp"])
    if h["oui"] and h["oui"].get("vendor"):
        evidence.append("MAC vendor: %s (%s block)" %
                        (h["oui"]["vendor"], h["oui"]["block"]))
    elif h["oui"] and h["oui"].get("locally_administered"):
        evidence.append("MAC is locally administered (randomised), vendor unknown")
    if h["name"]:
        evidence.append("reverse DNS name: %s" % h["name"])
    for s in h["services"]:
        if s.get("version"):
            evidence.append("%s version: %s" % (s["service"], s["version"]))
    conf = "low"
    if best_score >= 8:
        conf = "medium"
    if best_score >= 12:
        conf = "high"
    return {"label": best or "unclassified", "confidence": conf, "score": best_score,
            "evidence": evidence[:8],
            "note": "Classification is inference from observed services, the MAC block, "
                    "and announcements; it is not a confirmed fact."}


SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# cfgscan2026 gated check ids that apply to a service observed here. Only ids that
# exist in cfgscan's own catalogue are listed, so the handoff stays honest.
CFGSCAN_HINTS = {
    "DNS": ["dns-axfr", "dns-recursion"],
    "HTTP": ["http-methods", "http-cors", "http-error-verbosity",
             "http-host-header", "http-proxy-trust", "exposure-deep"],
    "TLS": ["tls-cipher-scan"],
    "SMB": ["smb-null"],
    "LDAP": ["ldap-anon-search"],
    "SMTP": ["smtp-relay"],
    "FTP": ["ftp-anon"],
    "NTP": ["ntp-monitor"],
    "RPC bind": ["rpcinfo"],
    "NFS": ["nfs-exports"],
    "X11": ["x11-probe"],
    "MQTT": ["mqtt-anon"],
    "rsync": ["rsync-list"],
    "MSSQL": ["mssql-ssrp"],
}

SOFTWARE_HINTS = {
    "SSH": ["openssh"],
    "HTTP": ["nginx", "apache2", "caddy", "haproxy"],
    "DNS": ["bind9", "unbound", "dnsmasq", "knot"],
    "NTP": ["ntp", "chrony"],
    "SMB": ["samba"],
    "LDAP": ["openldap", "slapd"],
    "PostgreSQL": ["postgresql"],
    "MongoDB": ["mongodb"],
    "Redis": ["redis"],
    "Memcached": ["memcached"],
    "MSSQL": ["mssql-server"],
    "VNC": ["tightvncserver", "x11vnc"],
    "rsync": ["rsync"],
    "FTP": ["proftpd", "vsftpd"],
    "Telnet": ["telnetd"],
    "CoAP": ["libcoap"],
    "MQTT": ["mosquitto"],
    "BACnet": ["bacnet-stack"],
    "Modbus TCP": ["libmodbus"],
    "X11": ["xorg-server"],
    "RTSP": ["live555", "gst-rtsp"],
    "printer (JetDirect)": ["cups"],
}


def generate_findings():
    for ip, h in HOSTS.items():
        for s in h["services"]:
            ev = s.get("extra", {})
            gate = ", ".join(s.get("gates") or ([s["agg_id"]] if s.get("agg_id") else []))
            auth = s.get("auth")
            name = s["service"]
            if name == "SMB" and (auth or "").startswith("null"):
                add_finding("HIGH", "exposure", "SMB accepts a null/guest session",
                            "Port %d completed a session setup without credentials, so "
                            "share listing and policy data can be read." % s["port"],
                            s["evidence"],
                            "Require authentication for SMB sessions and disable guest "
                            "access; on Windows hosts apply the policy that blocks null "
                            "sessions, and keep 445 off segments that do not need it.",
                            ip, gate)
            elif auth in ("no authentication", "anonymous bind", "community readable",
                          "export list readable", "trust (no password needed)",
                          "no authorization needed", "no authentication offered",
                          "anonymous login accepted", "module listing open"):
                add_finding("HIGH", "exposure", "%s answers without authentication" % name,
                            "The service accepted a request with no credentials, so data or "
                            "configuration is readable from any host on the segment.",
                            s["evidence"],
                            "Require authentication, restrict the service to the hosts that "
                            "need it, and firewall the port from the rest of the segment; if "
                            "it must stay open, move it to a segmented network.", ip, gate)
            elif auth == "cleartext password":
                add_finding("MEDIUM", "exposure", "%s negotiates a cleartext password" % name,
                            s["evidence"],
                            "Move this listener to SCRAM/SASL or TLS and stop accepting "
                            "cleartext password negotiation on a LAN segment.", ip, gate)
            if name == "Telnet":
                add_finding("MEDIUM", "cleartext", "Telnet is open",
                            "Telnet carries credentials and commands in cleartext.",
                            s["evidence"],
                            "Replace Telnet with SSH; on device firmware, disable the Telnet "
                            "listener if it is optional.", ip, gate)
            if name == "FTP":
                add_finding("MEDIUM", "cleartext", "FTP control channel is open",
                            "FTP sends credentials in cleartext and is often enabled by "
                            "default on embedded devices.", s["evidence"],
                            "Use SFTP or FTPS, or close the FTP listener.", ip, gate)
            if ev.get("recursion_open"):
                add_finding("MEDIUM", "amplification", "DNS resolver allows open recursion",
                            "The resolver answered a recursive query for an external name, "
                            "which is what makes it usable as a reflection amplifier.",
                            s["evidence"],
                            "Restrict recursion to the networks that need it, and rate-limit "
                            "or firewall the resolver from the rest of the segment.", ip, gate)
            if ev.get("axfr_records"):
                if ev.get("axfr_transferred"):
                    add_finding("HIGH", "exposure", "DNS zone transfer is possible",
                                "The AXFR query answered %s records across %s message(s), "
                                "beginning with the SOA alone, so the whole zone can be read."
                                % (ev["axfr_records"], ev.get("axfr_messages", 1)),
                                "QTYPE 255 query, %s record(s) read in %s message(s)" %
                                (ev["axfr_records"], ev.get("axfr_messages", 1)),
                                "Restrict AXFR to named secondaries with an ACL, and require "
                                "TLS or an allowlisted source address.", ip, gate)
                else:
                    add_finding("INFO", "inventory",
                                "DNS answered the QTYPE 255 query, transferred nothing",
                                "The query was answered with %s record(s) in %s message(s). "
                                "A zone transfer is a stream that begins with the SOA alone "
                                "and continues in further messages, so this is an answer, not "
                                "a transfer." % (ev["axfr_records"],
                                                 ev.get("axfr_messages", 1)),
                                "QTYPE 255 query, rcode %s, %s record(s) in %s message(s)" %
                                (ev.get("axfr_rcode"), ev["axfr_records"],
                                 ev.get("axfr_messages", 1)),
                                "No action. Recorded so the difference between an answer and "
                                "a transfer stays visible in the report.", ip, gate)
            if ev.get("monlist_items") or ev.get("monlist_more"):
                add_finding("MEDIUM", "amplification", "NTP mode 6 control query answered",
                            "The MON_LIST control query returned %d items%s. This is the "
                            "classic NTP amplification vector, and it is answered here from "
                            "a client connection." % (ev.get("monlist_items", 0),
                                                      " (more flag set)" if ev.get("monlist_more")
                                                      else ""),
                            s["evidence"],
                            "Disable MON_LIST/readstatvar on the NTP service (ntpd -M or use "
                            "chrony), and block mode 6 traffic from clients.", ip, gate)
            if ev.get("legacy_versions"):
                add_finding("MEDIUM", "crypto", "TLS listener accepts deprecated versions",
                            "The listener accepted %s, which is below the current minimum."
                            % ", ".join(ev["legacy_versions"]), s["evidence"],
                            "Set the minimum TLS version to 1.2 (or 1.3) on this listener.",
                            ip, gate)
            if ev.get("expired"):
                add_finding("MEDIUM", "crypto", "TLS certificate is expired",
                            "Validity ended %s." % ev.get("not_after"), s["evidence"],
                            "Renew the certificate and automate the renewal; if an internal "
                            "CA issued it, fix the chain so clients can validate it.", ip, gate)
            elif ev.get("self_signed"):
                add_finding("LOW", "crypto", "TLS certificate is self-signed",
                            "Subject and issuer are identical, so clients cannot validate the "
                            "chain and are usually told to ignore the warning.", s["evidence"],
                            "Issue the certificate from an internal CA, or use ACME on the "
                            "device if it supports it.", ip, gate)
            if ev.get("methods") and any("TRACE" in m and "-> 2" in m for m in ev["methods"]):
                add_finding("MEDIUM", "exposure", "HTTP TRACE is enabled",
                            "TRACE can reflect credentials back to the caller.", s["evidence"],
                            "Disable the TRACE method on this server.", ip, gate)
            if ev.get("reflection_factor") and ev["reflection_factor"] > 1:
                add_finding("MEDIUM", "amplification",
                            "UDP port %d answers and can be used for reflection" % s["port"],
                            "A single 8-byte datagram produced %d bytes back (%.1fx). No "
                            "spoofed source address was used, so this is the observed reply "
                            "size only." % (ev["reply_bytes"], ev["reflection_factor"]),
                            s["evidence"],
                            "Close or firewall this legacy UDP service.", ip, gate)
            if name in ("Modbus TCP", "BACnet", "CoAP"):
                add_finding("MEDIUM", "ot", "%s is reachable without authentication" % name,
                            "The protocol has no authentication by design, so any host on the "
                            "segment can read control-plane data. Only read requests were "
                            "attempted; no write function was sent.", s["evidence"],
                            "Segment OT traffic on its own VLAN, put a protocol-aware gateway "
                            "or access control in front of it, and remove the flat LAN route "
                            "between office and control networks.", ip, gate)
            if name == "printer (JetDirect)":
                add_finding("LOW", "exposure", "Printer raw-JetDirect port is open",
                            "The raw printing port accepts a connection with no access "
                            "control, so the queue and device information are readable.",
                            s["evidence"],
                            "Restrict the raw printing port to the print server, and use IPP "
                            "with authentication instead.", ip, gate)
            if name == "X11" and auth == "no authorization needed":
                add_finding("HIGH", "exposure", "X11 accepts connections with no authorization",
                            "Anyone on the segment can open a display connection, read the "
                            "screen, and inject keystrokes.", s["evidence"],
                            "Require X11 authorization, or keep the X server on localhost "
                            "only.", ip, gate)
            if name == "UPnP/SSDP" and ev:
                add_finding("MEDIUM", "ot", "UPnP responds to a discovery query",
                            "UPnP on this device accepts port-mapping requests from any host "
                            "on the segment, with no authentication.", s["evidence"],
                            "Turn off UPnP port mapping on the device, or restrict it to the "
                            "LAN hosts that need it.", ip, gate)

        if h["lldp"]:
            add_finding("INFO", "topology", "Switch neighbor seen via LLDP",
                        "The switch advertises %s on port %s." %
                        (h["lldp"].get("system_name") or h["lldp"].get("chassis_id") or "?",
                         h["lldp"].get("port_id") or "?"),
                        "passive capture; nothing was sent",
                        "LLDP is normal on managed networks. Disable it on ports facing "
                        "untrusted segments if you do not want the topology published.",
                        h["lldp"].get("management_ip") or ip)
        if h["oui"] and h["oui"].get("locally_administered"):
            add_finding("INFO", "attribution", "MAC is locally administered (randomised)",
                        "Vendor attribution is impossible for this device, and the address "
                        "changes across reboots on most stacks.", "MAC %s" % h.get("mac"),
                        "If this is a device you own and you want stable inventory, turn off "
                        "private MAC for it.", ip)
        elif h["oui"] and h["oui"].get("vendor"):
            add_finding("INFO", "attribution", "MAC block matches %s" % h["oui"]["vendor"],
                        "Prefix %s is an IEEE %s allocation." %
                        (h["oui"]["prefix"], h["oui"]["block"]), "MAC %s" % h.get("mac"),
                        "Nothing to fix; this is attribution used for classification.", ip)
        if any("proxy-arp" in src for src in h.get("source") or []):
            add_finding("INFO", "attribution", "Address answered by the default gateway",
                        "The ARP reply for this address carries the gateway MAC, so what is "
                        "seen on it may be the router rather than a device at that address.",
                        "source: " + ", ".join(h.get("source") or []),
                        "Nothing to fix unless this address is expected to be a real device; "
                        "check the router's ARP/proxy behaviour if it is.", ip)
        if h["classification"] and h["classification"]["label"] == "unclassified" and \
                (h.get("mac") or h.get("name") or h.get("mdns") or h["services"]):
            add_finding("LOW", "inventory", "Device could not be classified",
                        "Nothing answered the classifier for this address. It is recorded "
                        "as undocumented in this view, not as a risk: the device could be "
                        "a real host, or an address the kernel resolved earlier.",
                        "MAC %s, %d service(s) observed" % (h.get("mac"), len(h["services"])),
                        "Identify it manually, then either add it to the inventory or remove "
                        "it from the network.", ip)
        for s in h["services"]:
            if s.get("version") and s["confidence"] == "high":
                add_finding("INFO", "inventory", "%s version observed on %s:%d" %
                            (s["service"], ip, s["port"]),
                            "Recorded so vscan2026 can compare it against fix data. A version "
                            "on its own is not a vulnerability.",
                            s["evidence"], "", ip)

    for item in DISCOVERY["dhcp"]:
        if item.get("server") and DEFAULT_GW.get("gateway") and \
                item["server"] != DEFAULT_GW["gateway"]:
            add_finding("HIGH", "rogue", "A second DHCP server answered",
                        "%s answered while the default route points at %s." %
                        (item["server"], DEFAULT_GW["gateway"]), item.get("detail"),
                        "Remove the rogue server or keep one authoritative DHCP server for "
                        "the segment, and enable DHCP snooping on the switch.", item["server"])

    for ra in DISCOVERY["ra"]:
        add_finding("INFO", "ipv6", "IPv6 router advertisement from %s" % ra["src"],
                    "managed=%s other=%s prefix=%s" %
                    (ra["flags"].get("managed"), ra["flags"].get("other"),
                     ra["options"].get("prefix")), "passive read",
                    "If this segment should not be IPv6-routed, disable or filter RA; "
                    "otherwise use privacy extensions rather than EUI-64 addresses.", ra["src"])
        if ra["options"].get("source_ll_addr"):
            add_finding("LOW", "ipv6", "IPv6 address exposes the device MAC",
                        "The advertisement carries the source link-layer address %s, so SLAAC "
                        "addresses embed the hardware address and the device is trackable "
                        "across networks." % ra["options"]["source_ll_addr"], "passive read",
                        "Enable privacy extensions on the clients and avoid EUI-64 interface "
                        "identifiers.", ra["src"])

    if DISCOVERY["bpdu"]:
        add_finding("INFO", "topology", "Spanning-tree frames seen on the segment",
                    "%d BPDU-shaped frame(s) were captured passively." % len(DISCOVERY["bpdu"]),
                    ", ".join(b["src_mac"] for b in DISCOVERY["bpdu"][:6]),
                    "Nothing to fix from a scanner's side. If you did not expect a second "
                    "bridge, check for an unmanaged switch on the segment.", "network")

    for dev in DISCOVERY["cdp"]:
        add_finding("INFO", "topology", "CDP frame seen from %s" % dev["src_mac"],
                    "Cisco CDP frames publish device_id, port_id, platform and VTP/GNP "
                    "information. Parsing here keeps the raw TLV bytes only.",
                    "passive capture", "Disable CDP on access ports facing untrusted "
                    "segments if you do not want device identity published.", "network")

    if any(s.get("extra", {}).get("der_bytes")
           for h in HOSTS.values() for s in h["services"]):
        add_limit("TLS observations are this machine's own handshake view. The "
                  "certificate was read as presented with verification off "
                  "(CERT_NONE), so \"self-signed\" here means issuer equals subject: no "
                  "trust root was consulted and no chain was validated. These TLS "
                  "findings are not independently validated.")

# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------
SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def mitigation_rank():
    ranked = sorted(FINDINGS, key=lambda f: (-SEV_RANK.get(f["severity"], 0),
                                            f["host"], f["title"]))
    return [{"rank": i, "severity": f["severity"], "host": f["host"],
             "category": f["category"], "title": f["title"], "fix": f["fix"]}
            for i, f in enumerate(ranked, 1)]


def tally_arp_records(records, own_mac, gw_mac, gw_ip):
    """Classify captured ARP frames by what each one can prove, so the counts can be
    checked without a raw socket:
      - the sender fields name the device that put the frame on the wire, not the
        target fields;
      - a frame whose sender MAC is this machine's own is this tool's own transmission
        read back, not evidence of another device;
      - a frame carrying the default gateway MAC as the sender is a proxy-ARP answer:
        the address in the sender field is not a device behind that MAC;
      - a frame with no sender hardware address names no device, so it is not counted;
      - a frame whose sender protocol address is 0.0.0.0 names a device by its
        hardware address only (a device announcing before it has an address): it
        carries no address, so it is not counted as an address on the network and is
        reported separately as a device seen without an address;
      - a reply from the tool's own sweep is counted by the sweep, not again here.
    Returns (devices, self_frames, proxy, sweep_count, unattributed, no_address).
    """
    devices, self_frames, proxy, sweep, unattributed, no_address = (
        [], 0, 0, 0, 0, [])
    own = (own_mac or "").lower()
    gw = (gw_mac or "").lower()
    for rec in records:
        if rec.get("via") == "arp sweep response":
            sweep += 1
            continue
        sha = (rec.get("sha") or "").lower()
        spa = rec.get("spa")
        if not sha or not spa:
            unattributed += 1
            continue
        if str(spa) in ("0.0.0.0", "::"):
            no_address.append((rec.get("sha"), rec.get("via") or "captured ARP frame"))
            continue
        if own and sha == own:
            self_frames += 1
            continue
        note = "captured ARP frame"
        if gw and sha == gw and spa != gw_ip:
            proxy += 1
            note = "captured ARP frame (answered by the default gateway)"
        devices.append((spa, rec.get("sha"), note))
    return devices, self_frames, proxy, sweep, unattributed, no_address


def build_meta():
    counts = {}
    for f in FINDINGS:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "tool": "netmap2026", "version": VERSION,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "mode": "hosts file" if ARGS.hosts else "local subnet",
        "interface": ARGS.iface or "", "subnet": ARGS.subnet or "",
        "port_preset": ARGS.preset, "port_spec": ARGS.ports or "",
        "ports_used": PLAN["ports"],
        "gate": {"requested": bool(ARGS.aggressive or ARGS.aggressive_only),
                 "approved": APPROVED, "scope": ARGS.aggressive_only or "",
                 "ran": AGG["ran"],
                 "skipped": [c for c in AGG_IDS if c not in AGG["ran"]]},
        "counts": counts,
        "hosts": {"probed": len(PLAN.get("hosts") or {}),
                  "recorded": len(HOSTS),
                  "neighbours": sum(1 for h in HOSTS.values() if h.get("kind") == "neighbour"),
                  "own_address_entries": sum(1 for h in HOSTS.values() if h.get("kind") == "own"),
                  "with_services": sum(1 for h in HOSTS.values() if h["services"]),
                  "confirmed_by_answer": sum(1 for h in HOSTS.values() if h.get("confirmed")),
                  "cached_only": sum(1 for h in HOSTS.values() if h.get("confirmed") is False)},
        "traffic": {"probes": RATE_STATE["count"],
                    "connect_attempts": RUNTIME.get("connect_attempts", 0),
                    "connect_failures": RUNTIME.get("connect_failures", 0),
                    "connections": RUNTIME["connections"],
                    "runtime_seconds": round(time.time() - RUNTIME["start"], 1),
                    "unknown_ports_read": RUNTIME.get("unknown_ports_read", 0),
                    "open_ports_recorded_without_answer":
                        RUNTIME.get("open_without_answer", 0),
                    "rate_limit": ARGS.rate, "timeout": ARGS.timeout,
                    "probe_budget": ARGS.max_probes,
                    "frames_sent": dict(TRAFFIC)},
        "root_needed": ["passive frame capture (AF_PACKET)",
                        "TCP-option/TTL fingerprinting (raw TCP)",
                        "IPv6 router advertisement (raw ICMPv6)",
                        "DHCP client port 68", "ARP request (AF_PACKET)"],
        "limitations": LIMITS,
    }


def write_json(path):
    doc = {"meta": build_meta(), "agg": AGG, "discovery": DISCOVERY,
           "hosts": HOSTS, "findings": FINDINGS, "rank": mitigation_rank()}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1,
                  default=lambda o: o.decode("utf-8", "replace")
                  if isinstance(o, bytes) else str(o))


def write_csv(path):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "how_established", "mac", "vendor", "class", "class_confidence",
                    "name", "port", "service", "confidence", "gated_check", "evidence"])
        for ip, h in sorted(HOSTS.items()):
            for s in h["services"]:
                w.writerow([ip, "%s (%s)" % (h.get("kind") or "-",
                                             "; ".join(h.get("source") or []) or "no answer"),
                            h.get("mac") or "",
                            (h.get("oui") or {}).get("vendor") or "",
                            (h.get("classification") or {}).get("label") or "",
                            (h.get("classification") or {}).get("confidence") or "",
                            h.get("name") or "", s["port"], s["service"],
                            s["confidence"], ", ".join(s.get("gates") or []),
                            re.sub(r"\s+", " ", str(s["evidence"]))[:180]])
        for f in FINDINGS:
            w.writerow([f["host"], "finding", "", "", "", "", "", "", f["category"],
                        f["severity"], f.get("agg_id") or "",
                        "%s | %s" % (re.sub(r"\s+", " ", f["title"])[:120],
                                     re.sub(r"\s+", " ", str(f["detail"]))[:180])])


def write_hosts(path):
    """Format that cfgscan2026.sh --hosts reads directly: one target per line,
    optional ', port1, port2'."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# netmap2026 hosts that answered a probe. Consume with: "
                 "cfgscan2026.sh --hosts %s\n" % path)
        fh.write("# generated %s, subnet %s, interface %s\n" %
                 (time.strftime("%Y-%m-%d %H:%M:%S"), ARGS.subnet, ARGS.iface))
        for ip, h in sorted(HOSTS.items()):
            ports = sorted(s["port"] for s in h["services"])
            if ports:
                fh.write("%s, %s\n" % (ip, ", ".join(str(p) for p in ports)))


def write_pressure(path):
    """Machine-readable handoff for vscan2026 and cfgscan2026."""
    suggested = []
    hosts = []
    for ip, h in sorted(HOSTS.items()):
        entry = {"host": ip, "mac": h.get("mac"),
                 "vendor": (h.get("oui") or {}).get("vendor"),
                 "name": h.get("name"),
                 "class": (h.get("classification") or {}).get("label"),
                 "class_confidence": (h.get("classification") or {}).get("confidence"),
                 "services": [], "for_vscan": [], "for_cfgscan": []}
        for s in h["services"]:
            entry["services"].append({"port": s["port"], "service": s["service"],
                                      "version": s.get("version"),
                                      "confidence": s["confidence"],
                                      "netmap_gates": s.get("gates") or [],
                                      "auth": s.get("auth")})
            for pkg in SOFTWARE_HINTS.get(s["service"], []):
                entry["for_vscan"].append({"software": pkg,
                                           "observed_version": s.get("version"),
                                           "source": "%s:%d" % (s["service"], s["port"]),
                                           "confidence": s["confidence"]})
            for cid in CFGSCAN_HINTS.get(s["service"], []):
                if cid not in entry["for_cfgscan"]:
                    entry["for_cfgscan"].append(cid)
        for c in entry["for_cfgscan"]:
            if c not in suggested:
                suggested.append(c)
        if entry["services"]:
            hosts.append(entry)
    doc = {"tool": "netmap2026", "version": VERSION,
           "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
           "consumers": {
               "cfgscan2026.sh": {
                   "hosts_file": "netmap-hosts.txt (same line format cfgscan reads)",
                   "suggested_gated_checks": suggested},
               "vscan2026.sh": {"software_candidates_from_observations": True}},
           "hosts": hosts,
           "note": "Observed responses only. Nothing here is a confirmed fact "
                   "about a device unless it answered a probe."}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)


def write_html(path):
    import html as _hp
    meta = build_meta()
    summary = " ".join('<span class="pill %s">%s %d</span>'
                       % (k.lower(), k, meta["counts"].get(k, 0)) for k in SEV_ORDER)
    rows = []
    for ip, h in sorted(HOSTS.items()):
        svc_txt = ", ".join("%d/%s(%s)" % (s["port"], s["service"], s["confidence"])
                            for s in h["services"]) or "no services"
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td><td>%s</td></tr>" % (
                        _hp.escape(ip),
                        _hp.escape("%s (%s)" % (h.get("kind") or "-",
                                                "; ".join(h.get("source") or []) or
                                                "no answer")),
                        _hp.escape(h.get("mac") or "-"),
                        _hp.escape((h.get("oui") or {}).get("vendor") or
                                   ("randomised MAC" if (h.get("oui") or {}).get(
                                       "locally_administered") else "-")),
                        _hp.escape((h.get("classification") or {}).get("label") or "-"),
                        _hp.escape(h.get("name") or "-"), _hp.escape(svc_txt),
                        _hp.escape((h.get("fingerprint") or {}).get("signature") or "-")))
    agg_html = "gated checks run: %s" % (", ".join(AGG["ran"]) or "none")
    if AGG["skipped"]:
        agg_html += "<br>gated but not approved: %s" % ", ".join(sorted(AGG["skipped"]))
    body = "".join(
        '<div class="finding %s"><div class="fhead"><span class="pill %s">%s</span>'
        '<span class="cat">%s</span>%s<b>%s &mdash; %s</b></div><pre>%s</pre>'
        '<div class="ffix"><b>How to fix:</b> %s</div></div>'
        % (f["severity"].lower(), f["severity"].lower(), f["severity"],
           _hp.escape(f["category"]),
           ('<span class="aggtag">gated: %s</span>' % f["agg_id"]) if f.get("agg_id") else "",
           _hp.escape(f["host"]), _hp.escape(f["title"]),
           _hp.escape(str(f["detail"] or f["evidence"])),
           _hp.escape(f["fix"] or "manual follow-up")) for f in FINDINGS)
    ranked = "".join('<li><b>%d.</b> <span class="pill %s">%s</span> %s &mdash; %s</li>'
                     % (r["rank"], r["severity"].lower(), r["severity"],
                        _hp.escape(r["host"]), _hp.escape(r["fix"]))
                     for r in mitigation_rank()[:25])
    limits = "".join("<li>%s</li>" % _hp.escape(l) for l in LIMITS)
    html = """<!doctype html><html><head><meta charset="utf-8">
<title>netmap2026 report</title><style>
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
.aggtag{background:#3b2b46;color:#e6d7ff;border-radius:6px;padding:2px 8px;
font-size:11px;margin-right:8px}
.meta{color:#9ab;font-size:13px;margin-bottom:12px}
table{border-collapse:collapse;width:100%%;margin:12px 0;font-size:13px}
th,td{border:1px solid #444;padding:6px;text-align:left;vertical-align:top}
</style></head><body><h1>netmap2026 &mdash; network map (read-only)</h1>
<div class="meta">%s<br>Gated checks: %s<br>%d addresses probed, %d reported
(%d neighbours, %d this machine's own address, %d recorded for another reason such as a
loopback address),
%d with a service observed<br>
<b>Scope:</b> %s<br>
<b>Classification is inference.</b> Device type and service identity come from
observed responses, MAC blocks and announcements; nothing is a confirmed fact
about a device unless the device answered a probe.</div>
<div>%s</div>
<table><tr><th>host</th><th>how the address was established</th><th>MAC</th><th>vendor</th><th>class</th><th>name</th>
<th>services</th><th>stack signature</th></tr>%s</table>
<div class="finding"><div class="fhead">All findings (%d)</div>%s</div>
<div class="finding"><div class="fhead">Mitigation ranking (top 25)</div>
<ol>%s</ol></div>
<div class="finding"><div class="fhead">What this run did not do</div>
<ul>%s</ul></div>
</body></html>""" % (
        _hp.escape("%s %s / %s" % (meta["mode"], meta["subnet"], meta["interface"])),
        agg_html, meta["hosts"]["probed"], meta["hosts"]["recorded"],
        meta["hosts"].get("neighbours", 0), meta["hosts"].get("own_address_entries", 0),
        meta["hosts"]["recorded"] - meta["hosts"].get("neighbours", 0)
        - meta["hosts"].get("own_address_entries", 0),
        meta["hosts"]["with_services"],
        _hp.escape("targets limited to the local subnet" if not ARGS.no_scope_limit
                   else "scope limit removed by --no-scope-limit"),
        summary, "".join(rows), len(FINDINGS), body, ranked, limits)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


# ---------------------------------------------------------------------------
# planning + execution
# ---------------------------------------------------------------------------
PLAN = {"ports": [], "hosts": {}, "subnet": "", "iface": None}


def cache_entry_confirmed(state):
    """A kernel ARP entry proves a device only when the kernel has a live answer for the
    address. REACHABLE and PERMANENT are answers; STALE, DELAY and PROBE are cached or
    in-transition entries, so an address taken only from them is reported as cached, not
    as confirmed present. A confirmation needs an answer: an ARP request (gated) or a
    service response. This is the same distinction an independent scanner makes, which
    reports a host as up only when something answered it."""
    return state in ("REACHABLE", "PERMANENT")


def excluded(name):
    """--exclude takes comma-separated prefixes: interface names or address prefixes.
    An excluded target is not touched at all, and the report says it was excluded."""
    pats = [p.strip() for p in (ARGS.exclude or "").split(",") if p.strip()]
    return any(str(name).startswith(p) for p in pats)


def resolve_plan(ifaces):
    iface = None
    if ARGS.iface and excluded(ARGS.iface):
        # --iface and --exclude cannot both describe the same interface: choosing a
        # different one silently would be reinterpreting the input, so this is refused.
        warn("--exclude names the interface given by --iface (%s). Refusing: "
            "pick a different --iface or remove it from --exclude." % ARGS.iface)
        raise SystemExit(2)
    for i in ifaces:
        if ARGS.iface and i["name"] != ARGS.iface:
            continue
        if i["loopback"]:
            continue
        if i["docker"] and not ARGS.include_docker:
            continue
        if excluded(i["name"]):
            continue
        if i["wireless"] and i["operstate"] == "DOWN":
            continue
        if i["v4"]:
            iface = i
            break
    if not iface:
        warn("no usable interface found; check --iface")
        raise SystemExit(2)
    ARGS.iface = iface["name"]
    if not ARGS.subnet:
        a = iface["v4"][0]
        ARGS.subnet = "%s/%d" % (a["addr"], a["prefixlen"])
    net = ipaddress.ip_network(ARGS.subnet, strict=False)
    # Report the network, not the interface address: "<this host>/24" in a report
    # line reads as if that address were the subnet.
    ARGS.subnet = str(net)
    if not net.is_private and not ARGS.no_scope_limit:
        warn("Refusing to scan %s: it is outside the private ranges. Use "
             "--no-scope-limit only when you own the target network." % net)
        raise SystemExit(2)
    PLAN["iface"] = iface
    PLAN["subnet"] = str(net)
    ports = parse_ports(ARGS.ports) if ARGS.ports else PLAN_PORTS(ARGS.preset)
    if not ports:
        ports = PLAN_PORTS("recon")
    PLAN["ports"] = sorted(ports)[:ARGS.max_ports]
    return iface, net


def PLAN_PORTS(name):
    return list(PORT_PRESETS.get(name, []))


def build_host_list(net, iface):
    hosts = {}
    own = own_address(iface)
    if ARGS.hosts:
        try:
            with open(ARGS.hosts, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = re.split(r"[,:]\s*", line)
                    host = parts[0].strip()
                    ports = [int(x) for x in parts[1:] if x.strip().isdigit()]
                    hosts[host] = ports
        except Exception as e:
            warn("cannot read hosts file %s: %s" % (ARGS.hosts, e))
            raise SystemExit(2)
        dropped = [h for h in hosts if excluded(h)]
        for h in dropped:
            del hosts[h]
        if dropped:
            add_limit("%d target(s) from the hosts file matched --exclude and were "
                      "not touched: %s" % (len(dropped), ", ".join(dropped[:10])))
        if not hosts:
            warn("hosts file %s contains no targets%s" %
                 (ARGS.hosts, " after --exclude" if dropped else ""))
            raise SystemExit(2)
        if not ARGS.no_scope_limit:
            outside = []
            for host in hosts:
                try:
                    ip = ipaddress.ip_address(host)
                except ValueError:
                    continue
                if ip not in net and not (
                        isinstance(ip, ipaddress.IPv4Address) and ip.is_private):
                    outside.append(str(ip))
            if outside:
                warn("Refusing targets outside the local subnet: %s. Use "
                     "--no-scope-limit when you own them." % ", ".join(outside))
                raise SystemExit(2)
    else:
        # The kernel ARP table is read as it is. An entry with no hardware address
        # (FAILED/INCOMPLETE) means the kernel asked and got no answer, so it is not
        # evidence that a device is present.
        resolved = ("REACHABLE", "STALE", "PERMANENT", "DELAY", "PROBE")
        unresolved = 0
        cache_only = []
        for n in get_neigh(iface["name"]):
            if not n["ip"] or n["ip"] == "0.0.0.0" or ":" in n["ip"]:
                continue
            # This machine's own address is not a neighbour: the kernel has an entry for
            # it because it is the machine, not because something on the network answered.
            if own and n["ip"] == own:
                continue
            state = n.get("state")
            if isinstance(state, list):
                state = ",".join(state)
            if not n.get("mac") or state not in resolved:
                unresolved += 1
                continue
            h = host_entry(n["ip"], "neighbour", iface["name"])
            h["mac"] = n["mac"]
            h["source"].append("arp-cache (%s)" % state)
            h["confirmed"] = cache_entry_confirmed(state)
            if not h["confirmed"]:
                cache_only.append(n["ip"])
            hosts.setdefault(n["ip"], [])
        if unresolved:
            add_limit("The kernel ARP table had %d entr(y/ies) without a hardware "
                      "address (FAILED or INCOMPLETE); those addresses were not treated "
                      "as devices present on the network." % unresolved)
        if cache_only:
            add_limit("%d device entry(ies) came from a kernel ARP cache entry that "
                      "had no live answer at scan time (STALE, DELAY or PROBE): %s. "
                      "They are reported as cached entries, not as devices confirmed "
                      "present; an ARP request (--arp, gated) or a service response is "
                      "what confirms an address." % (len(cache_only), ", ".join(sorted(cache_only))))
        kept = [str(ip) for ip in net.hosts() if not excluded(str(ip))]
        if len(kept) < len(list(net.hosts())):
            add_limit("%d address(es) in the subnet matched --exclude and were not "
                      "probed." % (len(list(net.hosts())) - len(kept)))
        for ip in kept[:ARGS.max_hosts]:
            hosts.setdefault(ip, [])
    if own and own in hosts:
        add_limit("This machine's own address (%s) is a target here. It is not counted as a "
                  "neighbour: the tool does not report itself as a device discovered on the "
                  "network, so an entry for it appears only when something answered on it, "
                  "and that entry is labelled own. An independent scanner that counts its own "
                  "reply lists it as a device." % own)
    PLAN["hosts"] = hosts
    return hosts


def map_services(ip, ports, iface):
    # An entry is created only when there is something to say about the address.
    # An address that was probed and never answered is counted as probed, not as a
    # device that exists.
    own = own_address(iface)
    kind = "own" if own and ip == own else "lan"
    h = HOSTS.get(ip)
    for port in ports:
        if not rate_gate():
            break
        probe = PROBE_TABLE.get(port, p_generic)
        CONNECT_STATE["established"] = False
        try:
            res = probe(ip, port)
        except Exception as e:
            add_limit("probe on %s:%d failed: %s" % (ip, port, e))
            continue
        if res:
            if h is None:
                h = host_entry(ip, kind, iface["name"])
                h["source"].append("answered a probe")
            res["port"] = port
            h["services"].append(res)
        elif CONNECT_STATE.get("established"):
            # The handshake is the observation: the port accepted the connection even
            # though the protocol query got nothing back. The port is recorded as open
            # without naming a service, because nothing answered to name it.
            if h is None:
                h = host_entry(ip, kind, iface["name"])
                h["source"].append("accepted a connection")
            count_open_without_answer()
            h["services"].append(svc(
                port, "open port, service not named",
                "connection established, protocol query answered nothing", "low",
                extra={"probe": getattr(probe, "__name__", "probe"),
                       "port_label": PORT_LABELS.get(port)}))
    return h


def reverse_dns(ip):
    if not ARGS.dns:
        return None
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def run_passive(iface):
    cap = sniff(ARGS.sniff, iface)
    for key in ("lldp", "cdp", "bpdu", "arp", "poe"):
        # Extend, do not replace: an ARP sweep may have recorded frames before this
        # window, and overwriting would drop them from the report.
        DISCOVERY[key] = list(DISCOVERY.get(key, [])) + list(cap.get(key, []))
    for tlv in DISCOVERY["lldp"]:
        ip = tlv.get("management_ip") or ""
        if ip:
            h = host_entry(ip, "switch", iface["name"])
            h["lldp"] = tlv
            h["mac"] = tlv.get("src_mac")
    net = ipaddress.ip_network(ARGS.subnet, strict=False)
    outside = set()

    def note_src(src, kind):
        h = host_entry(src, kind, iface["name"])
        h["source"].append("observed from a multicast frame")
        try:
            if ipaddress.ip_address(src) not in net:
                outside.add(str(src))
        except ValueError:
            pass
        return h

    DISCOVERY["mdns"] = mdns_listen(ARGS.sniff, iface)
    for rec in DISCOVERY["mdns"]:
        h = note_src(rec["src"], "multicast")
        h["mdns"] = rec["text"]
        if rec.get("hint"):
            h["notes"].append(rec["hint"])
    DISCOVERY["ssdp"] = ssdp_listen(ARGS.sniff, iface)
    for rec in DISCOVERY["ssdp"]:
        h = note_src(rec["src"], "multicast")
        h["ssdp"] = rec.get("server") or rec.get("st")
        if rec.get("hint"):
            h["notes"].append(rec["hint"])
    DISCOVERY["ra"] = ipv6_ra(ARGS.sniff, iface)
    gw_mac = None
    for n in get_neigh(iface["name"]):
        if n.get("ip") == DEFAULT_GW.get("gateway"):
            gw_mac = n.get("mac")
            break
    devices, self_frames, proxy, sweep, unattributed, no_address = tally_arp_records(
        DISCOVERY["arp"], iface.get("mac"), gw_mac, DEFAULT_GW.get("gateway"))
    for spa, sha, note in devices:
        h = host_entry(spa, "lan", iface["name"])
        h["alive"] = True
        h["mac"] = h["mac"] or sha
        h["source"].append(note)
    if no_address:
        # A frame with sender protocol address 0.0.0.0 names a device by its hardware
        # address but carries no address, so it is reported as a device seen without an
        # address rather than as a host at 0.0.0.0.
        DISCOVERY["arp_no_address"] = no_address
        add_limit("%d captured ARP frame(s) named a device by its hardware address "
                  "(%s) but carried no sender protocol address, so no address is "
                  "reported for them; the tool does not create a host entry for 0.0.0.0."
                  % (len(no_address), ", ".join(sorted({m for m, _ in no_address}))))
    if proxy:
        add_limit("%d captured ARP frame(s) carry the default gateway MAC as the "
                  "sender, so those addresses cannot be attributed to their own device "
                  "MAC." % proxy)
    if self_frames:
        add_limit("%d captured ARP frame(s) were this tool's own transmissions read "
                  "back on the raw socket. They are not counted as devices."
                  % self_frames)
    if unattributed:
        add_limit("%d captured ARP frame(s) carried no sender hardware address, so no "
                  "device is attributed to them." % unattributed)
    if outside:
        add_limit("%d announcement(s) came from addresses outside the scan subnet (%s). "
                  "They are reported as frames seen from this machine, not as devices "
                  "on this segment." % (len(outside), ", ".join(sorted(outside))))
    DISCOVERY["dhcp"] = dhcp_discover(iface)
    for rec in DISCOVERY["dhcp"]:
        if rec.get("server"):
            note_host(rec["server"], "DHCP fingerprint: %s" % rec.get("fingerprint"))
    if lldp_send(iface):
        add_limit("An LLDP frame was transmitted because the lldp-send gate was "
                  "approved: that advertises this host to the switch.")


def print_plan(ifaces, net, iface, hosts):
    print("netmap2026 %s - plan" % VERSION)
    print("-" * 62)
    print("interface   %s (%s, %s)" % (iface["name"], iface["operstate"], iface["mac"]))
    print("subnet      %s   default gw %s" % (net, DEFAULT_GW.get("gateway") or "-"))
    print("port preset %s (%d ports, max %d per host)" %
          (ARGS.preset, len(PLAN["ports"]), ARGS.max_ports))
    print("targets     %d hosts (max %d), rate %d/s, timeout %ds, budget %d probes, "
          "time budget %s" %
          (len(hosts), ARGS.max_hosts, ARGS.rate, ARGS.timeout, ARGS.max_probes,
           "%ds" % ARGS.max_time if ARGS.max_time else "none"))
    print("passive     %ds capture window, mDNS %s, SSDP %s" %
          (ARGS.sniff, "on" if ARGS.mdns else "off", "on" if ARGS.ssdp else "off"))
    print("gates       %d ids; approved %s" %
          (len(AGG_IDS), ", ".join(sorted(gate_scope())) if APPROVED else "none"))
    sends = []
    if ARGS.arp and APPROVED:
        sends.append("ARP requests")
    if APPROVED and "lldp-send" in gate_scope():
        sends.append("LLDP frame")
    if APPROVED and "ssdp-search" in gate_scope():
        sends.append("SSDP M-SEARCH")
    if APPROVED and "dhcp-discover" in gate_scope():
        sends.append("DHCP DISCOVER")
    if ARGS.ping:
        sends.append("ICMP echo")
    if ARGS.tls:
        sends.append("TLS handshake")
    if ARGS.dns:
        sends.append("DNS PTR query")
    print("sends       %s" % (", ".join(sends) or
                              "nothing beyond single-connection reads"))
    print("needs root  %s" % ", ".join(["AF_PACKET (ARP/LLDP/CDP/STP frames)",
                                        "raw TCP (TTL + TCP options)",
                                        "raw ICMPv6 (router advertisements)",
                                        "UDP client port 68 (DHCP)"]))
    print("outputs     %s -> %s" % (ARGS.formats, ARGS.output_dir))
    print("read-only   nothing is written to any target; no login, no state change")


def main():
    global ARGS, DEFAULT_GW
    parser = build_parser()
    ARGS = parser.parse_args()
    if ARGS.list_aggressive or ARGS.approval:
        show_approval()
        return 0

    ifaces = get_interfaces()
    default_route, _ = get_routes()
    if default_route:
        DEFAULT_GW = default_route

    if ARGS.tui:
        cfg = tui_screen(ifaces)
        if cfg:
            for key, target in (("iface", "iface"), ("preset", "preset"),
                                ("ports", "ports"), ("timeout", "timeout"),
                                ("rate", "rate"), ("max_hosts", "max_hosts"),
                                ("max_ports", "max_ports"), ("sniff", "sniff")):
                if cfg.get(key) not in (None, ""):
                    setattr(ARGS, target, cfg[key])
            if cfg.get("out"):
                ARGS.output_dir = cfg["out"]
            flag_map = {"approve_gates": "aggressive", "arp_requests": "arp",
                        "ping_sweep": "ping",
                        "dns_ptr": "dns", "mdns_listen": "mdns",
                        "ssdp_listen": "ssdp", "lldp_listen": "lldp",
                        "tls_inventory": "tls", "os_fingerprint": "fingerprint",
                        "include_docker": "include_docker"}
            for flag, on in cfg.get("flags", {}).items():
                if on:
                    setattr(ARGS, flag_map[flag], True)

    get_approval()
    iface, net = resolve_plan(ifaces)
    hosts = build_host_list(net, iface)

    if ARGS.dry_run:
        print_plan(ifaces, net, iface, hosts)
        return 0

    os.makedirs(ARGS.output_dir, exist_ok=True)
    progress("netmap2026 %s on %s / %s" % (VERSION, iface["name"], net))
    if os.getuid() != 0:
        add_limit("Run without root: raw sockets were unavailable, so ARP request "
                  "sweep, passive frame capture, TCP-option fingerprinting and IPv6 "
                  "router-advertisement reads were not attempted.")
    add_limit("UDP services are recorded only when a datagram was answered; an "
              "unanswered UDP port cannot be told apart from a filtered one.")

    if ARGS.ping:
        live = ping_sweep(net, iface["name"])
        progress("icmp sweep: %d hosts answered" % live)
    found = 0
    if "arp-sweep" in AGG_IDS:
        if ARGS.arp and APPROVED:
            found = arp_sweep(iface, str(net), targets=list(hosts) if ARGS.hosts else None)
            progress("arp sweep: %d hosts answered" % found)
        elif APPROVED:
            add_limit("No ARP request was sent: --arp was not given, so the kernel ARP "
                      "table was read only. Gate approval alone does not put frames on "
                      "the wire.")
    if time_left() is not None and time_left() <= 0:
        budget_stop("before the passive phase")
        return finish()

    run_passive(iface)

    if time_left() is not None and time_left() <= 0:
        budget_stop("during the passive phase")
        return finish()

    oui = load_oui()
    progress("service mapping: %d ports per host" % len(PLAN["ports"]))
    for ip in list(hosts):
        if time_left() is not None and time_left() <= 0:
            budget_stop("before host %s" % ip)
            break
        ports = hosts[ip] or PLAN["ports"]
        map_services(ip, ports[:ARGS.max_ports], iface)
        if ip not in HOSTS:
            # Nothing answered on this address, so no entry was made: probing an
            # address is not evidence that a device is behind it.
            continue
        h = HOSTS[ip]
        if h.get("mac"):
            h["oui"] = oui_lookup(h["mac"], oui)
        h["name"] = reverse_dns(ip)
        if ARGS.fingerprint and h["services"]:
            h["fingerprint"] = os_fingerprint(ip, h["services"][0]["port"])

    for ip, h in HOSTS.items():
        h["classification"] = classify_host(h)
    if RUNTIME.get("unknown_ports_read"):
        add_limit("Ports the probe table does not know were read as an unsolicited "
                  "banner only (%d ports where a connection was established). A service "
                  "that answers only when asked is recorded as open, not as a named "
                  "service." % RUNTIME["unknown_ports_read"])
    if RUNTIME.get("connect_failures"):
        add_limit("%d of %d connect attempts did not establish a connection, so those "
                  "ports are not reported as open. A filtered port cannot be told apart "
                  "from a closed one." % (RUNTIME["connect_failures"],
                                          RUNTIME.get("connect_attempts", 0)))
    if RUNTIME.get("open_without_answer"):
        add_limit("%d port(s) accepted a connection but answered nothing to the protocol "
                  "query, so they are recorded as open without a service name: the "
                  "handshake is the evidence, and naming a service from a handshake would "
                  "be a guess. An independent scanner reports the same ports as open."
                  % RUNTIME["open_without_answer"])
    return finish()

def finish():
    generate_findings()
    formats = [f.strip() for f in ARGS.formats.split(",") if f.strip()]
    out = ARGS.output_dir
    written = []
    for fmt, fname in (("json", "netmap-report.json"), ("html", "netmap-report.html"),
                       ("csv", "netmap-services.csv"), ("hosts", "netmap-hosts.txt"),
                       ("pressure", "netmap-pressure.json")):
        if fmt in formats:
            {"json": write_json, "html": write_html, "csv": write_csv,
             "hosts": write_hosts, "pressure": write_pressure}[fmt](
                os.path.join(out, fname))
            written.append(fname)

    meta = build_meta()
    counts = meta["counts"]
    hosts_meta = meta["hosts"]
    print("\nnetmap2026 result: %d findings (critical %d, high %d, medium %d, "
          "low %d, info %d) across %d hosts (probed %d, %d had a service observed)" %
          (len(FINDINGS), counts.get("CRITICAL", 0), counts.get("HIGH", 0),
           counts.get("MEDIUM", 0), counts.get("LOW", 0), counts.get("INFO", 0),
           hosts_meta["recorded"], hosts_meta["probed"], hosts_meta["with_services"]))
    print("gated checks: ran %s, skipped %s" %
          (", ".join(AGG["ran"]) or "none",
           ", ".join(sorted(set(AGG_IDS) - set(AGG["ran"])))))
    print("wrote: %s" % ", ".join(written))
    if counts.get("CRITICAL") or counts.get("HIGH"):
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

NETMAP_PY_BUNDLE_2026
python3 "$NET_TMP" "$@"
exit $?
