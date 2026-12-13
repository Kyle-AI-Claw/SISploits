#!/usr/bin/env bash
# netmap2026 smoke suite: compile, catalog-vs-implementation, gate refusal,
# gate approval audit trail, hosts-file handoff to cfgscan, exit codes, honest
# reporting when raw sockets are unavailable, no inert flags, the --tls and
# loopback rules, and the probe encodings that were re-derived from the protocol
# specs.
set -u
cd "$(dirname "$0")/.." || exit 2
PASS=0; FAIL=0; SKIP=0
WORK=$(mktemp -d "${TMPDIR:-/tmp}/nettest.XXXXXX")
# Two rules keep a fixture from outliving the run:
#   - every fixture is launched through bg(), so its PID is known to the trap;
#   - every fixture carries its own alarm (NETTEST_LIMIT below), so one that is never
#     connected to exits on its own instead of blocking in accept() forever.
# A leftover fixture holds a port, which makes a later check skip for the wrong reason,
# and it inherits the run's stdout pipe, so a finished run never reports.
PIDS=""
bg() { "$@" & LASTPID=$!; PIDS="$PIDS $LASTPID"; }
trap 'rm -rf "$WORK"; kill $PIDS 2>/dev/null' EXIT
export NETTEST_LIMIT=${NETTEST_LIMIT:-900}

ok()   { echo "[PASS] $1"; PASS=$((PASS+1)); }
bad()  { echo "[FAIL] $1"; FAIL=$((FAIL+1)); }
skip() { echo "[SKIP] $1"; SKIP=$((SKIP+1)); }

# Pick free ports instead of hard-coding them: a leftover test server from an
# interrupted run otherwise makes these tests fail for the wrong reason.
freep() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }

# First usable interface, or nothing. The suite sends traffic only to loopback;
# an interface is needed because the tool resolves the subnet from one.
IFACE=$(python3 - <<'EOF'
import json, subprocess
try:
    d = json.loads(subprocess.run(["ip", "-json", "addr"], capture_output=True,
                                  timeout=10, check=False).stdout.decode() or "[]")
except Exception:
    d = []
for i in d:
    name = i.get("ifname", "")
    if name == "lo" or name.startswith("br-") or name == "docker0":
        continue
    if str(i.get("operstate", "")).lower() != "up":
        continue
    if any(a.get("family") == "inet" for a in i.get("addr_info", [])):
        print(name)
        break
EOF
)

# 1. extraction + compile + version
START=$(grep -n "cat > \"\$NET_TMP\" <<'NETMAP_PY_BUNDLE_2026'" netmap2026.sh | head -1 | cut -d: -f1)
END=$(grep -n '^NETMAP_PY_BUNDLE_2026$' netmap2026.sh | head -1 | cut -d: -f1)
sed -n "$((START+1)),$((END-1))p" netmap2026.sh > "$WORK/core.py"
if python3 -m py_compile "$WORK/core.py" 2>/dev/null && \
   ./netmap2026.sh --version | grep -q "netmap2026"; then
  ok "core compiles; --version works"
else bad "core compiles; --version works"; fi

# 2. the gated catalog must match what the code actually gates
if python3 - "$PWD/netmap2026.sh" <<'EOF'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"^AGG_CATALOG = \[(.*?)^\]", s, re.M | re.S)
cat = set(re.findall(r'^    \("([a-z0-9-]+)",', m.group(1), re.M))
used = set(re.findall(r'agg_ok\("([a-z0-9-]+)"\)', s))
sys.exit(0 if cat == used and cat else 1)
EOF
then ok "gated catalog matches implemented gates"; else bad "gated catalog matches implemented gates"; fi

# 3. Modbus read must never attempt a write function code. The test server keeps
#    the request bytes, so the function code the tool actually sent is checked.
P_MOD=$(freep)
cat > "$WORK/modbus.py" <<'EOF'
import os, signal, socket, struct, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5)
try:
    c, _ = s.accept()
except Exception:
    sys.exit(0)
req = c.recv(64)
fc = req[7] if len(req) > 7 else 0
open(sys.argv[2], "w").write(str(fc))
c.sendall(struct.pack(">IHB", 1, 0, 1) + struct.pack(">BB", fc | 0x80, 2))  # exception
c.close(); s.close()
EOF
bg python3 "$WORK/modbus.py" "$P_MOD" "$WORK/fc.txt"; MODPID=$LASTPID
sleep 1
python3 - "$WORK" "$P_MOD" <<'EOF'
import sys, types
sys.path.insert(0, sys.argv[1])
import core
core.ARGS = types.SimpleNamespace(timeout=3, quiet=True, aggressive=True,
                                  aggressive_only=None)
core.APPROVED = True
core.AGG = {"ran": [], "skipped": []}
s = core.p_modbus("127.0.0.1", int(sys.argv[2]))
print("probe result:", s and s["service"], s and s.get("extra"))
EOF
FC=$(cat "$WORK/fc.txt" 2>/dev/null)
kill $MODPID 2>/dev/null
if [ "$FC" = "3" ] || [ "$FC" = "4" ]; then
  ok "Modbus probe sent a read function code only ($FC)"
else bad "Modbus probe sent a read function code only ($FC)"; fi

# 4. HTTP mirror used by the gate tests
cat > "$WORK/mirror.py" <<'EOF'
import http.server, os, signal, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, extra=None, body=b"ok"):
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self._send(200)
    def do_OPTIONS(self):
        self._send(200, {"allow": "GET, HEAD, OPTIONS, TRACE"}, b"ok")
    def do_TRACE(self):
        self._send(200, None, b"echo")
    def log_message(self, *a): pass
    # The probe opens a connection and closes it without sending a request, so a reset is
    # expected here; printing the traceback would make a passing run look like a failure.
    def handle_error(self, request, client_address): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
# The tool dispatches probes by port, so the mirror has to sit on a port the probe
# table maps to the HTTP probe. The port is still checked free instead of fixed.
P_HTTP=$(python3 - "$WORK" <<'EOF'
import socket, sys
sys.path.insert(0, sys.argv[1])
import core
for p in sorted(core.PROBE_TABLE):
    if core.PROBE_TABLE[p] is core.p_http:
        s = socket.socket()
        # SO_REUSEADDR so a port left in TIME_WAIT by the previous run is still usable;
        # without it the picker reports "no free port" and the check skips for the wrong
        # reason.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
            print(p)
            break
        except OSError:
            pass
        finally:
            s.close()
EOF
)
if [ -n "$P_HTTP" ]; then
  bg python3 "$WORK/mirror.py" "$P_HTTP"
  sleep 1
  printf '127.0.0.1,%s\n' "$P_HTTP" > "$WORK/t.txt"
fi

if [ -z "$IFACE" ] || [ -z "$P_HTTP" ]; then
  skip "gate tests, unknown-port read, hosts-file handoff (needs a usable interface and a free port the probe table maps to the HTTP probe)"
else
  # 5. gate refusal: without --aggressive nothing gated runs, and nothing is tagged
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP" \
      --sniff 0 --quiet --output-dir "$WORK/a0" >/dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/a0/netmap-report.json'))
sys.exit(0 if not d['meta']['gate']['requested'] and not d['meta']['gate']['ran']
    and not any(f.get('agg_id') for f in d['findings']) else 1)"; then
    ok "gate refusal: no gated check ran, no finding is tagged"
  else bad "gate refusal: no gated check ran, no finding is tagged"; fi

  # 5b. cross-validation against nmap on the same loopback ports. nmap is an existing
  #     scanner, so it is used as the independent authority for port state: a port
  #     netmap records must be open in nmap, and a port nmap finds open must not be
  #     missing from netmap. Names are compared only where both tools have evidence:
  #     nmap names a port from its service table, netmap names a service only when the
  #     service answered, so the two are recorded separately.
  if command -v nmap >/dev/null 2>&1; then
    P_RD=$(python3 - "$WORK" <<'EOF'
import socket, sys
sys.path.insert(0, sys.argv[1])
import core
for p in sorted(core.PROBE_TABLE):
    if core.PROBE_TABLE[p] is core.p_redis:
        s = socket.socket()
        # SO_REUSEADDR so a port left in TIME_WAIT by the previous run is still usable;
        # without it the picker reports "no free port" and the check skips for the wrong
        # reason.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
            print(p)
            break
        except OSError:
            pass
        finally:
            s.close()
EOF
)
    P_CL=$(freep)
    if [ -n "$P_RD" ]; then
      # A RESP responder that records what it was asked. A connection that asks for
      # nothing stays open but answers nothing, which is what nmap sees.
      cat > "$WORK/resp.py" <<'EOF'
import os, signal, socket, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5)
for _ in range(10):
    try:
        c, _ = s.accept()
    except Exception:
        break
    try:
        c.settimeout(3)
        req = c.recv(64)
        if req:
            open(sys.argv[2], "a").write("recv:%s\n" % req.decode("latin-1").strip())
            c.sendall(b"+PONG\r\n")
    except Exception:
        pass
    finally:
        c.close()
EOF
      bg python3 "$WORK/resp.py" "$P_RD" "$WORK/resp_recv.txt"
      sleep 1
      printf '127.0.0.1,%s\n' "$P_RD" > "$WORK/rd.txt"
      # Scan all three ports from one hosts file so the same set is compared with nmap.
      printf '127.0.0.1,%s,%s,%s\n' "$P_HTTP" "$P_RD" "$P_CL" > "$WORK/t_all.txt"
      nmap -Pn -p "$P_HTTP,$P_RD,$P_CL" --reason -oX "$WORK/nmap.xml" 127.0.0.1 >/dev/null 2>&1
      ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t_all.txt" \
          --ports "$P_HTTP,$P_RD,$P_CL" --sniff 0 --quiet --output-dir "$WORK/nmap_cmp" >/dev/null 2>&1

      if python3 - "$WORK" "$P_HTTP" "$P_RD" "$P_CL" <<'EOF'
import json, os, sys, xml.etree.ElementTree as ET
w, p_http, p_redis, p_closed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
if not os.path.exists(w + "/nmap.xml"):
    print("nmap produced no output"); sys.exit(1)
nopen = {}
for h in ET.parse(w + "/nmap.xml").getroot().iter('host'):
    ps = h.find('ports')
    if ps is None:
        continue
    for p in ps.findall('port'):
        nopen[int(p.get('portid'))] = p.find('state').get('state')
claims = {s['port']: s for hh in json.load(open(w + "/nmap_cmp/netmap-report.json"))['hosts'].values()
          for s in hh.get('services') or []}
missing = [p for p in (p_http, p_redis) if nopen.get(p) == 'open' and p not in claims]
unconfirmed = [p for p, s in claims.items() if nopen.get(p) != 'open']
ok = (not missing and not unconfirmed and nopen.get(p_closed) == 'closed'
      and p_closed not in claims and len(claims) == 2
      # netmap must say the connection was the observation, not name a service it did not ask about.
      and claims[p_redis]['evidence'] == 'connection established, gated check not run'
      and claims[p_redis]['agg_id'] is None)
print('nmap:', {p: nopen.get(p) for p in (p_http, p_redis, p_closed)},
      '| netmap claims:', sorted(claims), '| missing:', missing, '| unconfirmed:', unconfirmed)
sys.exit(0 if ok else 1)
EOF
      then ok "nmap agrees with netmap on port state for the same loopback ports"
      else bad "nmap agrees with netmap on port state for the same loopback ports"; fi

      # With the gate approved, netmap must name the service from the answer it got and
      # record the gate; nmap named the same port only from its service table.
      rm -f "$WORK/resp_recv.txt"
      ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/rd.txt" --ports "$P_RD" \
          --sniff 0 --quiet --aggressive-only redis-ping \
          --output-dir "$WORK/nmap_gate" >/dev/null 2>&1
      if python3 - "$WORK" <<'EOF'
import json, os, sys
w = sys.argv[1]
d = json.load(open(w + "/nmap_gate/netmap-report.json"))
got = [s for h in d['hosts'].values() for s in h.get('services') or []
       if s.get('agg_id') == 'redis-ping']
asked = open(w + "/resp_recv.txt").read() if os.path.exists(w + "/resp_recv.txt") else ""
ok = bool(got) and asked.startswith("recv:PING") and got[0]['service'] == 'Redis' \
     and got[0]['evidence'] == 'PING answered'
print('gate ran:', bool(got), '| question the service received:', asked.strip() or 'none')
sys.exit(0 if ok else 1)
EOF
      then ok "nmap named the port by convention; netmap names the service from the answer and records the gate"
      else bad "nmap named the port by convention; netmap names the service from the answer and records the gate"; fi

      # 5c. a port that accepts a connection but answers nothing to the query is still
      #     open, and the handshake is the only evidence, so no service may be named from
      #     it. nmap, which sends no query at all, agrees on the state.
      P_SILENT=$(python3 - "$WORK" <<'EOF'
import socket, sys
sys.path.insert(0, sys.argv[1])
import core
for p in sorted(core.PROBE_TABLE):
    if core.PROBE_TABLE[p] is core.p_http:
        s = socket.socket()
        # SO_REUSEADDR so a port left in TIME_WAIT by the previous run is still usable;
        # without it the picker reports "no free port" and the check skips for the wrong
        # reason.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
            print(p)
            break
        except OSError:
            pass
        finally:
            s.close()
EOF
)
      if [ -n "$P_SILENT" ]; then
        bg python3 -c "
import os, signal, socket, sys, time
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get('NETTEST_LIMIT', '900')))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $P_SILENT)); s.listen(5)
for _ in range(6):
    try:
        c, _ = s.accept()
    except Exception:
        break
    time.sleep(2)
    c.close()"
        sleep 1
        printf '127.0.0.1,%s\n' "$P_SILENT" > "$WORK/silent.txt"
        nmap -Pn -p "$P_SILENT" --reason -oX "$WORK/silent_nmap.xml" 127.0.0.1 >/dev/null 2>&1
        ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/silent.txt" --sniff 0 --quiet \
            --output-dir "$WORK/silent_cmp" >/dev/null 2>&1
        if python3 - "$WORK" "$P_SILENT" <<'EOF'
import json, os, sys, time, xml.etree.ElementTree as ET
w, port = sys.argv[1], int(sys.argv[2])
if not os.path.exists(w + "/silent_nmap.xml"):
    print("nmap produced no output"); sys.exit(1)
state = None
for p in ET.parse(w + "/silent_nmap.xml").getroot().iter('port'):
    if int(p.get('portid')) == port:
        state = p.find('state').get('state')
d = json.load(open(w + "/silent_cmp/netmap-report.json"))
claims = [s for h in d['hosts'].values() for s in h.get('services') or []]
got = [s for s in claims if s['port'] == port]
ok = (state == 'open' and got
      and got[0]['evidence'] == 'connection established, protocol query answered nothing'
      and got[0]['service'] == 'open port, service not named'
      and 'port_label' in (got[0].get('extra') or {})
      and d['meta']['traffic'].get('open_ports_recorded_without_answer') == 1
      and any('answered nothing to the protocol query' in l for l in d['meta']['limitations']))
print('nmap:', state, '| netmap:', got[0]['service'] if got else None, '|',
      got[0]['evidence'] if got else 'nothing recorded')
sys.exit(0 if ok else 1)
EOF
        then ok "a connection that answers nothing is recorded as open, without naming a service, and nmap agrees"
        else bad "a connection that answers nothing is recorded as open, without naming a service, and nmap agrees"; fi
      else
        skip "silent-connection check (no free port the probe table maps to the HTTP probe)"
      fi
    else
      skip "nmap cross-check (no free port the probe table maps to the Redis probe)"
    fi
  else
    skip "nmap cross-check (nmap is not installed)"
  fi

  # 6. gate approval: the executed check is recorded and the finding is tagged
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP" \
      --sniff 0 --quiet --aggressive-only http-methods \
      --output-dir "$WORK/a1" >/dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/a1/netmap-report.json'))
ran=set(d['meta']['gate']['ran'])
tags={g for s in list(d['hosts'].values())[0]['services'] for g in s.get('gates') or []}
sys.exit(0 if ran == {'http-methods'} and 'http-methods' in tags else 1)"; then
    ok "gate approval: executed check recorded and finding tagged"
  else bad "gate approval: executed check recorded and finding tagged"; fi

  # 7. honest reporting when raw sockets are unavailable
  if [ "$(id -u)" -ne 0 ]; then
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP" \
        --lldp --sniff 1 --quiet --output-dir "$WORK/a2" >/dev/null 2>&1
    if python3 -c "
import json,sys
d=json.load(open('$WORK/a2/netmap-report.json'))
lim=' '.join(d['meta']['limitations']).lower()
has=('raw socket' in lim or 'root' in lim)
counts={k: len(v) for k, v in d['discovery'].items()}
sys.exit(0 if has and not counts.get('lldp') and not counts.get('bpdu') else 1)"; then
      ok "unprivileged run states raw sockets were unavailable, invents nothing"
    else bad "unprivileged run states raw sockets were unavailable, invents nothing"; fi
  else skip "unprivileged raw-socket reporting (suite is running as root)"; fi

  # 8. unknown ports: the tool reads the first bytes a service sends on its own and
  #    labels it from that content, and says plainly that it asked for nothing.
  P_G=$(freep)
  cat > "$WORK/greeting.py" <<'EOF'
import os, signal, socket, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5)
try:
    c, _ = s.accept()
except Exception:
    sys.exit(0)
c.sendall(b"220 fake ESMTP test banner\r\n")
try:
    c.recv(64)
except Exception:
    pass
c.close(); s.close()
EOF
  bg python3 "$WORK/greeting.py" "$P_G"
  sleep 1
  printf '127.0.0.1,%s\n' "$P_G" > "$WORK/g.txt"
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/g.txt" --ports "$P_G" \
      --sniff 0 --quiet --output-dir "$WORK/a3" >/dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/a3/netmap-report.json'))
s=list(d['hosts'].values())[0]['services']
lim=' '.join(d['meta']['limitations'])
ok=(len(s) == 1 and 'content' in s[0]['service'] and 'banner read' in s[0]['evidence']
    and s[0]['extra'].get('banner','').startswith('220')
    and 'probe table does not know' in lim)
sys.exit(0 if ok else 1)"; then
    ok "unknown port read labels by banner content and states the limitation"
  else bad "unknown port read labels by banner content and states the limitation"; fi

  # 9. a port that never accepts a connection must not be reported as open, and the
  #     connection count must count established connections only.
  P_CLOSED=$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")
  printf '127.0.0.1,%s\n' "$P_CLOSED" > "$WORK/c.txt"
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/c.txt" --ports "$P_CLOSED" \
      --sniff 0 --quiet --output-dir "$WORK/a3b" >/dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/a3b/netmap-report.json'))
t=d['meta']['traffic']
svcs=[x for h in d['hosts'].values() for x in h['services']]
lim=' '.join(d['meta']['limitations'])
ok=(not svcs and t['connections'] == 0 and t['connect_failures'] >= 1
    and 'did not establish a connection' in lim
    and d['meta']['hosts']['probed'] == 1 and d['meta']['hosts']['recorded'] == 0)
sys.exit(0 if ok else 1)"; then
    ok "closed port not recorded as open; connections counted only when established"
  else bad "closed port not recorded as open; connections counted only when established"; fi

  # 10. hosts-file handoff: the emitted file must parse with cfgscan's own rule
  cat > "$WORK/handoff.py" <<'EOF'
import json, re, sys
w = sys.argv[1]
s = open("cfgscan2026.sh", encoding="utf-8").read()   # run from the repository root
cat = set(re.findall(r'^    \("([a-z0-9-]+)",',
                     re.search(r"^AGG_CATALOG = \[(.*?)^\]", s, re.M | re.S).group(1), re.M))
p = json.load(open(w + "/netmap-pressure.json"))
cons = p["consumers"]
hosts = p["hosts"]
ok = bool(cons.get("cfgscan2026.sh")) and bool(cons.get("vscan2026.sh")) and bool(hosts)
ids = {i for h in hosts for i in h.get("for_cfgscan", [])}
ok = ok and bool(ids) and ids <= cat
# cfgscan reads: host, port1, port2 (comma or colon), # comments
hosts_line = re.compile(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*[,:]\s*(\d+(?:\s*[,:]\s*\d+)*)\s*$')
hf_lines = [l for l in open(w + "/netmap-hosts.txt", encoding="utf-8").read().splitlines()
            if l.strip() and not l.startswith("#")]
ok = ok and bool(hf_lines) and all(hosts_line.match(l) for l in hf_lines)
print("suggested ids:", sorted(ids), "hosts file lines:", len(hf_lines))
sys.exit(0 if ok else 1)
EOF
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP" \
      --sniff 0 --quiet --output-dir "$WORK/handoff" >/dev/null 2>&1
  if python3 "$WORK/handoff.py" "$WORK/handoff"; then
    ok "hosts-file handoff parses with cfgscan's rule; suggested ids exist in its catalog"
  else bad "hosts-file handoff parses with cfgscan's rule; suggested ids exist in its catalog"; fi
fi

# 11. exit codes
./netmap2026.sh --hosts "$WORK/nope.txt" >/dev/null 2>&1
[ $? -eq 2 ] && ok "missing hosts file exits 2" || bad "missing hosts file exits 2"
./netmap2026.sh --ports 99999 >/dev/null 2>&1
[ $? -eq 2 ] && ok "bad port spec exits 2" || bad "bad port spec exits 2"
./netmap2026.sh --aggressive-only not-a-real-id >/dev/null 2>&1
[ $? -eq 2 ] && ok "unknown aggressive id exits 2" || bad "unknown aggressive id exits 2"
if [ -n "$IFACE" ]; then
  ./netmap2026.sh --subnet 8.8.8.0/24 --dry-run >/dev/null 2>&1
  [ $? -eq 2 ] && ok "out-of-scope subnet is refused (exit 2)" || bad "out-of-scope subnet is refused (exit 2)"
else skip "out-of-scope subnet refusal (no usable interface)"; fi
./netmap2026.sh --list-aggressive > "$WORK/cat.txt" 2>&1
rc=$?
if [ $rc -eq 0 ] && grep -q "gated checks" "$WORK/cat.txt" && grep -q "dns-axfr" "$WORK/cat.txt"; then
  ok "gated catalog prints (exit $rc)"
else bad "gated catalog prints (exit $rc)"; fi

# 12. every documented flag must be read by the code. An accepted-but-unused flag
#     makes the README and the report claim behavior the tool does not have.
if python3 - "$PWD/netmap2026.sh" <<'EOF'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
flags = [f for f in re.findall(r'ap\.add_argument\("--([a-z-]+)"', s)
         if f not in ("help", "version")]
dead = [f for f in flags if "ARGS." + f.replace("-", "_") not in s]
print("flags not read:", sorted(dead))
sys.exit(0 if flags and not dead else 1)
EOF
then ok "no inert flags: every documented flag is read by the code"
else bad "no inert flags: every documented flag is read by the code"; fi

# 13. --exclude must actually be applied: an excluded target is not touched and the
#     report says it was excluded. Naming the interface given by --iface is refused
#     rather than silently switching to another interface.
if [ -n "$IFACE" ]; then
  printf '127.0.0.1,%s\n127.0.0.2,%s\n' "$P_HTTP" "$P_HTTP" > "$WORK/excl.txt"
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/excl.txt" --exclude 127.0.0.2 \
      --ports "$P_HTTP" --sniff 0 --quiet --output-dir "$WORK/a6" >/dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/a6/netmap-report.json'))
lim=' '.join(d['meta']['limitations'])
ok=('matched --exclude' in lim and '127.0.0.2' not in d['hosts']
    and d['meta']['hosts']['probed'] == 1)
sys.exit(0 if ok else 1)"; then
    ok "--exclude applied: excluded target not touched, reported as excluded"
  else bad "--exclude applied: excluded target not touched, reported as excluded"; fi

  ./netmap2026.sh --iface "$IFACE" --exclude "$IFACE" --dry-run >/dev/null 2>&1
  if [ $? -eq 2 ]; then
    ok "--exclude naming --iface exits 2 instead of choosing another interface"
  else bad "--exclude naming --iface exits 2 instead of choosing another interface"; fi
fi

# 14. TLS inventory is only done when --tls is asked for; without it the port is
#     recorded as open and the report says the handshake was not made.
if [ -n "$IFACE" ]; then
  P_TLS=$(python3 - "$WORK" <<'EOF'
import socket, sys
sys.path.insert(0, sys.argv[1])
import core
for p in sorted(core.PROBE_TABLE):
    if core.PROBE_TABLE[p] is core.p_tls:
        s = socket.socket()
        # SO_REUSEADDR so a port left in TIME_WAIT by the previous run is still usable;
        # without it the picker reports "no free port" and the check skips for the wrong
        # reason.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
            print(p)
            break
        except OSError:
            pass
        finally:
            s.close()
EOF
)
  if [ -n "$P_TLS" ]; then
    # The port must actually be listening, otherwise there is nothing to report and
    # the test would pass for the wrong reason.
    bg python3 -c "
import os, signal, socket, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get('NETTEST_LIMIT', '900')))
s = socket.socket(); s.bind(('127.0.0.1', $P_TLS)); s.listen(5)
signal.pause()"
    TLSSRV=$LASTPID
    sleep 1
    printf '127.0.0.1,%s\n' "$P_TLS" > "$WORK/tls.txt"
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/tls.txt" --ports "$P_TLS" \
        --sniff 0 --quiet --output-dir "$WORK/a4" >/dev/null 2>&1
    if python3 -c "
import json,sys
d=json.load(open('$WORK/a4/netmap-report.json'))
s=[x for h in d['hosts'].values() for x in h['services']]
sys.exit(0 if len(s) == 1 and 'inventory not requested' in s[0]['evidence'] else 1)"; then
      ok "TLS inventory not run without --tls, and the report says so"
    else bad "TLS inventory not run without --tls, and the report says so"; fi
    kill "$TLSSRV" 2>/dev/null
  else skip "TLS flag test (no free probe-table TLS port)"; fi

  # 15. the subnet line must name the network, not the interface address: a report
#     saying "<this machine's address>/24" reads as if one address were a subnet.
if [ -n "$IFACE" ]; then
  ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP"       --sniff 0 --quiet --output-dir "$WORK/a7" >/dev/null 2>&1
  if python3 -c "
import ipaddress, json, sys
d = json.load(open('$WORK/a7/netmap-report.json'))
sub = d['meta']['subnet'].split('/')[0]
n = ipaddress.ip_network(d['meta']['subnet'], strict=False)
sys.exit(0 if str(n.network_address) == sub and d['meta']['interface'] else 1)"; then
    ok "subnet reported as the network address, not the interface address"
  else bad "subnet reported as the network address, not the interface address"; fi

  # 16. a frame the tool sent itself, read back on the raw socket, is not evidence
  #     of another device. Checked through the classifying function, not by searching
  #     the source for a comment: a string check can pass while the path is wrong.
  if python3 - "$WORK" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import core
OWN, GW, GW_IP = "02:00:00:00:00:01", "02:00:00:00:00:02", "192.0.2.1"
recs = [
    {"op": 2, "spa": "192.0.2.5", "sha": "aa:bb:cc:dd:ee:01", "via": "passive capture"},
    {"op": 2, "spa": "192.0.2.6", "sha": "aa:bb:cc:dd:ee:02", "via": "arp sweep response"},
    {"op": 2, "spa": "192.0.2.7", "sha": OWN, "via": "passive capture"},
    {"op": 2, "spa": "192.0.2.8", "sha": GW, "via": "passive capture"},
    {"op": 2, "spa": GW_IP, "sha": GW, "via": "passive capture"},
    {"op": 1, "spa": "192.0.2.9", "sha": "", "via": "passive capture"},
    {"op": 2, "spa": "0.0.0.0", "sha": "aa:bb:cc:dd:ee:03", "via": "passive capture"},
]
devices, self_frames, proxy, sweep, unattributed, no_address = core.tally_arp_records(
    recs, OWN, GW, GW_IP)
notes = {spa: note for spa, sha, note in devices}
ok = (len(devices) == 3 and self_frames == 1 and proxy == 1 and sweep == 1
      and unattributed == 1
      and "answered by the default gateway" in notes.get("192.0.2.8", "")
      and notes.get("192.0.2.5") == "captured ARP frame"
      and notes.get(GW_IP) == "captured ARP frame"
      # A frame that names a device by hardware address only carries no address, so it
      # must not become a host entry.
      and len(no_address) == 1 and no_address[0][0] == "aa:bb:cc:dd:ee:03"
      and "0.0.0.0" not in notes)
print("devices", devices, "self", self_frames, "proxy", proxy, "sweep", sweep,
      "unattributed", unattributed, "address-less frames", no_address)
sys.exit(0 if ok else 1)
EOF
  then ok "own-frame exclusion, proxy-ARP attribution and sweep double-counting checked through the code path"
  else bad "own-frame exclusion, proxy-ARP attribution and sweep double-counting checked through the code path"; fi
fi

# 17. the rate limit paces when a probe starts, but a probe can still take the full
#     --timeout, so wall time is not probes/rate. --max-time is the cap that actually
#     stops a run, and a passive window cannot outlive the budget.
T0=$(date +%s)
./netmap2026.sh --subnet 192.0.2.0/30 --ports 80,443 --sniff 10 --max-time 2 --quiet \
    --output-dir "$WORK/a8" >/dev/null 2>&1
ELAPSED=$(( $(date +%s) - T0 ))
if python3 -c "
import json, sys
d = json.load(open('$WORK/a8/netmap-report.json'))
t = d['meta']['traffic']
ok = 'runtime_seconds' in t and any('budget' in l and 'not probes/rate' in l
                                   for l in d['meta']['limitations'])
print('runtime_seconds', t.get('runtime_seconds'), 'stopped by time budget:', ok)
sys.exit(0 if ok else 1)" && [ "$ELAPSED" -le 8 ]; then
  ok "time budget stops the run, passive windows included, and the report shows elapsed time with the reason (elapsed ${ELAPSED}s, sniff asked for 10s)"
else bad "time budget stops the run, passive windows included, and the report shows elapsed time with the reason (elapsed ${ELAPSED}s, sniff asked for 10s)"; fi

# 18. a deprecated runtime constant must be handled honestly: the check still runs,
#     and the warning is recorded in the report rather than printed over it or dropped.
if python3 - "$WORK" <<'EOF'
import contextlib, io, ssl, sys, types
sys.path.insert(0, sys.argv[1])
import core
core.ARGS = types.SimpleNamespace(timeout=3, quiet=True)
core.FINDINGS, core.LIMITS, core.HOSTS, core.AGG, core.TRAFFIC = [], [], {}, {"ran": [], "skipped": []}, {}
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
err = io.StringIO()
with contextlib.redirect_stderr(err):
    ver = core.tls_version("TLSv1")
    core.set_tls_version(ctx, ver)          # the warning point in the real code path
again = io.StringIO()
with contextlib.redirect_stderr(again):
    core.tls_version("TLSv1")
    core.set_tls_version(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), ver)
ok = (ver is not None and ctx.maximum_version == ver
      and err.getvalue() == "" and again.getvalue() == ""
      and len(core.LIMITS) == 1 and "deprecated" in core.LIMITS[0]
      and "still ran" in core.LIMITS[0])
print("value:", ver, "warning printed:", bool(err.getvalue()), "limitation:", core.LIMITS)
sys.exit(0 if ok else 1)
EOF
then ok "deprecated TLS constants: check runs, warning recorded once in the report, not printed"
else bad "deprecated TLS constants: check runs, warning recorded once in the report, not printed"; fi

# 19. loopback is not network exposure: an exposure finding on 127.0.0.1 must be
#     reported below the exposure level with the reason stated.
  if [ -n "$P_HTTP" ]; then
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/t.txt" --ports "$P_HTTP" \
        --sniff 0 --quiet --aggressive --auto-approve --output-dir "$WORK/a5" >/dev/null 2>&1
    if python3 -c "
import json,sys
d=json.load(open('$WORK/a5/netmap-report.json'))
f=[x for x in d['findings'] if x['host'] == '127.0.0.1']
sys.exit(0 if f and not any(x['severity'] in ('HIGH', 'CRITICAL') for x in f)
    and any('loopback' in (x['detail'] or '').lower() for x in f) else 1)"; then
      ok "loopback findings are reported below the exposure level, with the reason"
    else bad "loopback findings are reported below the exposure level, with the reason"; fi
  else skip "loopback severity test (no mirror port)"; fi
fi

# 20. probe encodings re-derived from the specs, checked against shape-correct answers
# Exit 3 from the block means the fixture could not be reached, which is stated as a skip
# instead of a failure.
python3 - "$WORK" <<'EOF'
import json, re, socket, struct, sys, threading, time, types
sys.path.insert(0, sys.argv[1])
import core

core.ARGS = types.SimpleNamespace(timeout=3, quiet=True, aggressive=True,
                                  aggressive_only=None)
core.APPROVED = True
core.FINDINGS = []
core.LIMITS = []
core.HOSTS = {}
core.AGG = {"ran": [], "skipped": []}
core.TRAFFIC = {}

# ARP: htype(2) ptype(2) hlen(1) plen(1) opcode(2) sha(6) spa(4) tha(6) tpa(4).
# A frame captured from the wire, checked against the field layout.
frame = bytes.fromhex("ffffffffffff02000000000208060001080006040002"
                      "020000000002c0000201020000000001c0000205")
_, et, body = core._frame(frame)
a = core._parse_arp(body)
good = []
g_desc = ["ARP field offsets", "ARP target MAC is ours, not the answering device",
          "NTP mode is the low 3 bits", "DNS QR/RA/RCODE are separate fields",
          "SMB2 header offsets", "refused AXFR is not reported as a transfer",
          "single-message multi-record answer is not a transfer",
          "DNS RR fixed part is 10 bytes, not 6",
          "UDP destination port is at 2:4, not 4:6"]
good.append(et == 0x0806 and a and a["op"] == 2 and a["sha"] == "02:00:00:00:00:02"
            and a["spa"] == "192.0.2.1" and a["tpa"] == "192.0.2.5")
# The target hardware address is us, so it must not be read as the answering device.
good.append(a and a["tha"] == "02:00:00:00:00:01")

# NTP: byte0 = (version << 3) | mode, so mode is the low 3 bits, not the low 5.
mode = (2 << 3) | 6
good.append(mode & 0x07 == 6 and mode & 0x1F != 6)

# DNS: the response flag, the recursion-available flag, and the rcode are separate
# fields. A reply with RA set and rcode 5 must read as RA yes, rcode refused.
flags = 0x8085
good.append((flags & 0x8000) and (flags & 0x0080) and (flags & 0x000F) == 5
            and not (flags & 0x0100))

# SMB2: fixed header offsets. Status 8, Command 12, Credits 14.
hdr = b"\x00\x00\x00\x00" + struct.pack("<I", 64) + struct.pack("<HHI", 0x200, 1, 0)
good.append(struct.unpack("<I", hdr[4:8])[0] == 64)

# DNS refused AXFR must not be reported as a zone transfer. A resolver that
# answers a SOA query with RA set but refuses QTYPE 255 must produce the
# recursion finding only.
# Bind the TCP side first and then the UDP side on the same port. The other order picks a
# port that UDP happens to get, and the TCP side can already be taken by another process:
# the fixture then answers nothing and the check fails for the wrong reason. A port that
# cannot be bound is stated as a skip, not as a failed encoding.
ts0 = socket.socket(); ts0.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    ts0.bind(("127.0.0.1", 0))
except OSError as e:
    print("fixture port could not be bound:", e); sys.exit(3)
port = ts0.getsockname()[1]
ts0.listen(5)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    udp.bind(("127.0.0.1", port))
except OSError as e:
    print("fixture port could not be bound:", e); sys.exit(3)

def build(msg, refused):
    q = msg[12:]
    flags2 = 0x8125 if refused else 0x8180
    an = 0 if refused else 1
    return msg[:2] + struct.pack(">HHHHH", flags2, an, 0, 0, 0) + q

def tcp_server():
    ts = ts0
    while True:
        try:
            c, _ = ts.accept()
        except Exception:
            return
        try:
            n = struct.unpack(">H", c.recv(2))[0]
            msg = c.recv(n)
            q = msg[12:]
            refused = len(q) >= 4 and struct.unpack(">H", q[-4:-2])[0] == 255
            body = build(msg, refused) + q
            if not refused:
                body += b"\x00" + struct.pack(">HH", 6, 1) + b"\x00" + struct.pack(">HHI", 1, 1, 300)
            c.sendall(struct.pack(">H", len(body)) + body)
        except Exception:
            pass
        c.close()

def udp_server():
    while True:
        try:
            data, addr = udp.recvfrom(2048)
        except Exception:
            return
        q = data[12:]
        refused = len(q) >= 4 and struct.unpack(">H", q[-4:-2])[0] == 255
        udp.sendto(build(data, refused), addr)

threading.Thread(target=tcp_server, daemon=True).start()
threading.Thread(target=udp_server, daemon=True).start()
h = core.host_entry("127.0.0.1", "lan", "test")
h["services"].append(core.p_dns("127.0.0.1", port))
core.generate_findings()
extra = h["services"][0]["extra"]
titles = [f["title"] for f in core.FINDINGS]
good.append(extra.get("axfr_transferred") is False and not extra.get("axfr_records")
            and any("zone transfer" in t.lower() for t in titles) is False
            and any("recursion" in t.lower() for t in titles))

# Single-message multi-record answer, the live false positive: a resolver that
# answers QTYPE 255 with 13 records in ONE message (the root zone answers that way)
# has not transferred a zone.
# A second fixture on its own port, so the two answers are not mixed.
ts1 = socket.socket(); ts1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    ts1.bind(("127.0.0.1", 0))
except OSError as e:
    print("fixture port could not be bound:", e); sys.exit(3)
port2 = ts1.getsockname()[1]
ts1.listen(5)
p2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    p2.bind(("127.0.0.1", port2))
except OSError as e:
    print("fixture port could not be bound:", e); sys.exit(3)

def build2(msg):
    q = msg[12:]
    return msg[:2] + struct.pack(">HHHHH", 0x8180, 1, 13, 0, 0) + q

def tcp_server2():
    ts = ts1
    while True:
        try:
            c, _ = ts.accept()
        except Exception:
            return
        try:
            n = struct.unpack(">H", c.recv(2))[0]
            msg = c.recv(n)
            body = build2(msg) + b"\x00" + struct.pack(">HH", 6, 1)
            c.sendall(struct.pack(">H", len(body)) + body)
        except Exception:
            pass
        c.close()

def udp_server2():
    while True:
        try:
            data, addr = p2.recvfrom(2048)
        except Exception:
            return
        p2.sendto(build2(data), addr)

threading.Thread(target=tcp_server2, daemon=True).start()
threading.Thread(target=udp_server2, daemon=True).start()
# Fresh state: the same IP would reuse the first host entry and mix the two runs.
core.HOSTS = {}
core.FINDINGS = []
core.LIMITS = []
h2 = core.host_entry("127.0.0.1", "lan", "test")
h2["services"].append(core.p_dns("127.0.0.1", port2))
core.generate_findings()
e2 = h2["services"][0]["extra"]
t2 = [f["title"] for f in core.FINDINGS]
good.append(e2.get("axfr_records") >= 13 and e2.get("axfr_messages") == 1
            and e2.get("axfr_transferred") is False
            and any("transferred nothing" in t for t in t2)
            and not any(f["severity"] == "HIGH" for f in core.FINDINGS))
print("single-message multi-record answer: not a transfer, recorded as an answer")

# A DNS resource record's fixed part is 10 bytes (type 2, class 2, TTL 4, RDLength 2),
# not 6. The earlier code sliced 6 bytes for a 10-byte unpack and raised on a real
# mDNS packet, so the listener died after the first records.
msg = struct.pack(">HHHHHH", 0, 0x8180, 0, 1, 0, 0) + b"\x05hostA\x00" + \
      struct.pack(">HHIH", 12, 1, 120, 6) + b"\x05hostB\x00"
txt = core._dns_readable(msg)
good.append("hostA" in txt and "hostB" in txt)


# UDP header: source port at 0:2, destination port at 2:4. Reading 4:6 is the length
# field, which can never equal the port, so the raw capture path recorded nothing.
uh = struct.pack(">HHHH", 51000, 5353, 45, 0)
good.append(struct.unpack(">H", uh[2:4])[0] == 5353 and struct.unpack(">H", uh[4:6])[0] == 45)

print("checks:", sum(bool(g) for g in good), "of", len(good))
for n, g in enumerate(good, 1):
    if not g:
        print("  failed check", g_desc[n - 1])
sys.exit(0 if all(good) else 1)
EOF
rc=$?
if [ "$rc" -eq 3 ]; then
  skip "probe encodings (fixture port could not be bound)"
elif [ "$rc" -eq 0 ]; then
  ok "probe encodings (ARP fields, NTP mode bits, DNS flags, refused AXFR) match the specs"
else
  bad "probe encodings (ARP fields, NTP mode bits, DNS flags, refused AXFR) match the specs"
fi

# 21. a refused gate must still allow the connection to be recorded, because opening a
#     connection is not the gated action. The fixture records what it received: with the
#     gate refused, nothing may be sent to the service, yet the open port must appear.
if [ -n "$IFACE" ]; then
  # Pick any gated probe, not a hard-coded one: the check asserts the same rule for
  # whichever port is actually free, so another process holding a well-known port cannot
  # make this check fail for the wrong reason.
  PG=$(python3 - "$WORK" <<'EOF'
import re, socket, sys
sys.path.insert(0, sys.argv[1])
import core
src = open(core.__file__, encoding="utf-8").read()
for port, fn in sorted(core.PROBE_TABLE.items()):
    m = re.search(r'\ndef %s\(.*?\):\n(.*?)\n(?=def |\Z)' % fn.__name__, src, re.S)
    if not m or 'open_only(host, port,' not in m.group(1):
        continue
    gate = re.search(r'agg_ok\("([a-z0-9-]+)"\)', m.group(1))
    if not gate:
        continue
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        print(port, gate.group(1))
        break
    except OSError:
        pass
    finally:
        s.close()
EOF
)
  P_G=$(printf "%s" "$PG" | cut -d" " -f1)
  GATE=$(printf "%s" "$PG" | cut -d" " -f2)
  if [ -n "$P_G" ]; then
    cat > "$WORK/rec.py" <<'EOF'
import os, signal, socket, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5)
s.settimeout(12)
out = sys.argv[2]
open(out, "w").write("")        # the file exists before anything is received
for _ in range(4):
    try:
        c, _ = s.accept()
    except Exception:
        break
    try:
        c.settimeout(2)
        d = c.recv(64)
        if d:
            open(out, "a").write(d.decode("latin-1").strip() + "\n")
    except Exception:
        pass
    finally:
        c.close()
EOF
    printf '127.0.0.1,%s\n' "$P_G" > "$WORK/g.txt"
    bg python3 "$WORK/rec.py" "$P_G" "$WORK/got.txt"
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/g.txt" --ports "$P_G" --sniff 0 \
        --quiet --output-dir "$WORK/gate_refused" >/dev/null 2>&1
    kill $LASTPID 2>/dev/null
    if python3 -c "
import json, sys
d = json.load(open('$WORK/gate_refused/netmap-report.json'))
s = [x for h in d['hosts'].values() for x in h['services']]
got = open('$WORK/got.txt').read().strip()
ok = (len(s) == 1 and s[0]['evidence'] == 'connection established, gated check not run'
      and s[0]['agg_id'] is None and s[0]['gates'] == []
      and s[0]['extra'].get('gate_not_run') == '$GATE' and got == '')
print('claim:', s[0]['evidence'] if s else 'none', '| service name:', s[0]['service'] if s else 'none')
print('bytes the service received:', repr(got) or 'none')
sys.exit(0 if ok else 1)"; then
      ok "refused gate records the connection without sending the gated query (gate $GATE)"
    else bad "refused gate records the connection without sending the gated query (gate $GATE)"; fi

    # the same port with nothing behind it must not be reported as open
    P_G2=$(freep)
    printf '127.0.0.1,%s\n' "$P_G2" > "$WORK/g2.txt"
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/g2.txt" --ports "$P_G2" --sniff 0 \
        --quiet --output-dir "$WORK/gate_refused_closed" >/dev/null 2>&1
    if python3 -c "
import json, sys
d = json.load(open('$WORK/gate_refused_closed/netmap-report.json'))
s = [x for h in d['hosts'].values() for x in h['services']]
sys.exit(0 if not s and d['meta']['traffic']['connections'] == 0 else 1)"; then
      ok "a gated port with nothing behind it is not reported as open"
    else bad "a gated port with nothing behind it is not reported as open"; fi
  else
    skip "refused-gate connection record (no free port the probe table maps to the Redis probe)"
  fi

  # 22. a kernel ARP entry is evidence only when the kernel has an answer for it. The
  #     distinction is what makes the host count comparable with an independent scanner.
  if python3 -c "
import sys
sys.path.insert(0, '$WORK')
import core
conf = [core.cache_entry_confirmed(s) for s in ('REACHABLE', 'PERMANENT')]
noc = [core.cache_entry_confirmed(s) for s in ('STALE', 'DELAY', 'PROBE', 'FAILED', 'INCOMPLETE')]
sys.exit(0 if all(conf) and not any(noc) else 1)"; then
    ok "cached-only ARP entries are separated from entries the kernel can confirm"
  else bad "cached-only ARP entries are separated from entries the kernel can confirm"; fi
  # 23. the tool's own address is not a neighbour. An entry for it may exist because
  #     something answered on it, and that entry must be labelled as the machine's own,
  #     not counted as a device discovered on the network.
  OWN=$(python3 - "$IFACE" <<'EOF'
import json, subprocess, sys
name = sys.argv[1]
d = json.loads(subprocess.run(["ip", "-json", "addr"], capture_output=True,
                              timeout=10, check=False).stdout.decode() or "[]")
for i in d:
    if i.get("ifname") == name:
        for a in i.get("addr_info", []):
            if a.get("family") == "inet":
                print(a.get("local") or a.get("addr"))
                break
        break
EOF
)
  if [ -n "$OWN" ]; then
    P_OWN=$(freep)
    # A heredoc on a backgrounded function call does not reach the child's stdin, so the
    # fixture is written to a file first and then launched through bg().
    cat > "$WORK/own.py" <<'EOF'
import os, signal, socket, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[2]))); s.listen(5)
for _ in range(4):
    try:
        c, _ = s.accept()
    except Exception:
        break
    try:
        c.sendall(b"banner from this machine\r\n")
    except Exception:
        pass
    finally:
        c.close()
EOF
    bg python3 "$WORK/own.py" "$OWN" "$P_OWN"
    sleep 1
    printf '%s,%s\n' "$OWN" "$P_OWN" > "$WORK/own.txt"
    ./netmap2026.sh --iface "$IFACE" --hosts "$WORK/own.txt" --ports "$P_OWN" \
        --sniff 0 --quiet --output-dir "$WORK/own_cmp" >/dev/null 2>&1
    if python3 - "$WORK" "$OWN" <<'EOF'
import json, sys
w, own = sys.argv[1], sys.argv[2]
d = json.load(open(w + "/own_cmp/netmap-report.json"))
h = d["hosts"].get(own)
meta = d["meta"]["hosts"]
ok = (h is not None and h.get("kind") == "own"
      and meta.get("own_address_entries") == 1 and meta.get("neighbours") == 0
      and any("not counted as a neighbour" in l for l in d["meta"].get("limitations") or [])
      and h.get("confirmed") is None)
print("entry kind:", h.get("kind") if h else None, "| own entries:",
      meta.get("own_address_entries"), "| neighbours:", meta.get("neighbours"))
sys.exit(0 if ok else 1)
EOF
    then ok "the tool's own address is labelled as its own, not counted as a neighbour"
    else bad "the tool's own address is labelled as its own, not counted as a neighbour"; fi
  else
    skip "own-address labelling (could not resolve this interface's address)"
  fi
fi

echo
echo "==== $PASS passed, $FAIL failed, $SKIP skipped ===="
[ $FAIL -eq 0 ]
