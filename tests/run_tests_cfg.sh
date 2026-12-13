#!/usr/bin/env bash
# cfgscan2026 smoke suite: compile, local scan, cred gating, cred approval,
# remote mode, bad-input guard.
set -u
cd "$(dirname "$0")/.." || exit 2
PASS=0; FAIL=0
WORK=$(mktemp -d "${TMPDIR:-/tmp}/cfgtest.XXXXXX")
# Every fixture is launched through bg(), so the trap knows its PID. A fixture that is
# never connected to carries its own alarm, so it cannot outlive the run: a leftover
# fixture holds a port, which makes a later check fail for the wrong reason.
PIDS=""
bg() { "$@" & LASTPID=$!; PIDS="$PIDS $LASTPID"; }
trap 'rm -rf "$WORK"; kill $PIDS 2>/dev/null' EXIT
export NETTEST_LIMIT=${NETTEST_LIMIT:-900}

ok()   { echo "[PASS] $1"; PASS=$((PASS+1)); }
bad()  { echo "[FAIL] $1"; FAIL=$((FAIL+1)); }

# Pick a free port instead of hard-coding one: a leftover test server from an
# interrupted run otherwise makes these tests fail for the wrong reason.
freep() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }

# 1. extraction + compile + version
START=$(grep -n "cat > \"\$CFG_TMP\" <<'CFGSCAN_PY_BUNDLE_2026'" cfgscan2026.sh | head -1 | cut -d: -f1)
END=$(grep -n '^CFGSCAN_PY_BUNDLE_2026$' cfgscan2026.sh | head -1 | cut -d: -f1)
sed -n "$((START+1)),$((END-1))p" cfgscan2026.sh > "$WORK/core.py"
if python3 -m py_compile "$WORK/core.py" 2>/dev/null && \
   ./cfgscan2026.sh --version | grep -q "cfgscan2026 v"; then
  ok "core compiles; --version works"
else bad "core compiles; --version works"; fi

# 2. local scan: exit 0/1, JSON parses, HTML has structure
./cfgscan2026.sh --json-out "$WORK/l.json" --report "$WORK/l.html" \
    >/dev/null 2>&1
rc=$?
if [ $rc -eq 0 ] || [ $rc -eq 1 ]; then ok "local scan exit code ($rc)"
else bad "local scan exit code ($rc)"; fi
if python3 -c "import json; json.load(open('$WORK/l.json'))" 2>/dev/null && \
   grep -q "cfgscan2026" "$WORK/l.html" && \
   grep -q "findings" "$WORK/l.html"; then
  ok "local JSON/HTML structure"
else bad "local JSON/HTML structure"; fi

# 3. credential gating: declined approval => zero attempts, INFO note
echo "n" | ./cfgscan2026.sh --credential-check \
    --json-out "$WORK/g.json" >/dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/g.json'))
sys.exit(0 if d['cred']['attempts']==0 and d['cred']['declined'] else 1)"; then
  ok "cred module declined => 0 attempts"
else bad "cred module declined => 0 attempts"; fi

# 4. credential approval path: default admin/admin accepted on a
#    controlled Basic-auth server => CRITICAL finding, attempts>0
cat > "$WORK/basicauth.py" <<'EOF'
import base64, http.server, os, signal, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get("NETTEST_LIMIT", "900")))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get("Authorization", "") == \
            "Basic " + base64.b64encode(b"admin:admin").decode()
        if not ok:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="t"')
            self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
P1=$(freep)
bg python3 "$WORK/basicauth.py" "$P1"; SRV=$LASTPID
sleep 1
printf '127.0.0.1,%s\n' "$P1" > "$WORK/t.txt"
echo "APPROVE" | ./cfgscan2026.sh --hosts "$WORK/t.txt" --credential-check \
    --max-attempts 3 --delay 0.1 --json-out "$WORK/c.json" >/dev/null 2>&1
kill $SRV 2>/dev/null
if python3 -c "
import json,sys
d=json.load(open('$WORK/c.json'))
c=d['cred']
sys.exit(0 if c['approved'] and c['attempts']>0 and c['successes']==1 and
    any(f['sev']=='critical' for f in d['findings']) else 1)"; then
  ok "cred module approved: default accepted => CRITICAL"
else bad "cred module approved: default accepted => CRITICAL"; fi

# 5. remote mode with targets file (open port + closed port)
P2=$(freep)
bg python3 -c "
import http.server, os, signal, sys
signal.signal(signal.SIGALRM, lambda *a: sys.exit(0))
signal.alarm(int(os.environ.get('NETTEST_LIMIT', '900')))
http.server.HTTPServer(('127.0.0.1', $P2), http.server.SimpleHTTPRequestHandler).serve_forever()" >/dev/null 2>&1
SRV2=$LASTPID
sleep 1
printf '127.0.0.1,%s\n127.0.0.99,%s\n' "$P2" "$P2" > "$WORK/t2.txt"
./cfgscan2026.sh --hosts "$WORK/t2.txt" --json-out "$WORK/r.json" \
    >/dev/null 2>&1
rc=$?
kill $SRV2 2>/dev/null
if [ $rc -eq 0 ] || [ $rc -eq 1 ]; then ok "remote mode completes ($rc)"
else bad "remote mode completes ($rc)"; fi
if python3 -c "
import json,sys
d=json.load(open('$WORK/r.json'))
sys.exit(0 if any(f['host']=='127.0.0.1' for f in d['findings']) and
    not any(f['host']=='127.0.0.99' for f in d['findings']) else 1)"; then
  ok "remote findings attributed to the right host"
else bad "remote findings attributed to the right host"; fi

# 6. bad inputs exit 2
./cfgscan2026.sh --hosts "$WORK/nope.txt" >/dev/null 2>&1
[ $? -eq 2 ] && ok "missing hosts file exits 2" || bad "missing hosts file exits 2"
./cfgscan2026.sh --ports 99999 >/dev/null 2>&1
[ $? -eq 2 ] && ok "bad port spec exits 2" || bad "bad port spec exits 2"
./cfgscan2026.sh --aggressive-only not-a-real-id >/dev/null 2>&1
[ $? -eq 2 ] && ok "unknown aggressive id exits 2" || bad "unknown aggressive id exits 2"

# 7. aggressive catalog prints and exits 0 without scanning
./cfgscan2026.sh --list-aggressive > "$WORK/cat.txt" 2>&1
rc=$?
if [ $rc -eq 0 ] && grep -q "AGGRESSIVE MODE" "$WORK/cat.txt" && \
   grep -q "http-cors" "$WORK/cat.txt"; then
  ok "aggressive catalog prints (exit $rc)"
else bad "aggressive catalog prints (exit $rc)"; fi

# 8. gate: same target, no --aggressive => no aggressive findings
cat > "$WORK/webmirror.py" <<'EOF'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, extra=None, body=b"x"):
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/cfgscan-probe"):
            self._send(500, None, b"Traceback (most recent call last):\n  File \"app.py\", line 1\n")
            return
        o = self.headers.get("Origin", "")
        extra = {}
        if o:
            extra["access-control-allow-origin"] = o
            extra["access-control-allow-credentials"] = "true"
        if self.headers.get("Host") == "cfgscan-probe.invalid":
            body = b"hello cfgscan-probe.invalid"
        elif self.headers.get("X-Forwarded-For"):
            body = b"client: " + self.headers.get("X-Forwarded-For").encode()
        else:
            body = b"x"
        self._send(200, extra, body)
    def do_OPTIONS(self):
        self._send(200, {"allow": "GET, POST, TRACE, DELETE"}, b"ok")
    def do_TRACE(self):
        self._send(200, None, b"echo")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
P3=$(freep)
bg python3 "$WORK/webmirror.py" "$P3"; SRV3=$LASTPID
sleep 1
printf '127.0.0.1,%s\n' "$P3" > "$WORK/t3.txt"
./cfgscan2026.sh --hosts "$WORK/t3.txt" --json-out "$WORK/a0.json" >/dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/a0.json'))
sys.exit(0 if not d.get('agg',{}).get('enabled') and
    not any(f.get('agg') for f in d['findings']) else 1)"; then
  ok "gate: no aggressive findings without --aggressive"
else bad "gate: no aggressive findings without --aggressive"; fi

# 9. full aggressive run: executed set + tagged findings
./cfgscan2026.sh --hosts "$WORK/t3.txt" --aggressive \
    --json-out "$WORK/a1.json" >/dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/a1.json'))
ran={a['id'] for a in d['agg']['ran']}
ids={f.get('agg_id') for f in d['findings'] if f.get('agg')}
need={'http-methods','http-cors','http-error-verbosity','http-host-header','http-proxy-trust'}
sys.exit(0 if d['agg']['enabled'] and need <= ran and need <= ids else 1)"; then
  ok "aggressive run records executed checks + tags findings"
else bad "aggressive run records executed checks + tags findings"; fi

# 10. --aggressive-only scope: http-cors only
./cfgscan2026.sh --hosts "$WORK/t3.txt" --aggressive-only http-cors \
    --json-out "$WORK/a2.json" >/dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/a2.json'))
ran={a['id'] for a in d['agg']['ran']}
sys.exit(0 if ran == {'http-cors'} and
    all(f.get('agg_id')=='http-cors' for f in d['findings'] if f.get('agg')) else 1)"; then
  ok "--aggressive-only restricts scope to the named ids"
else bad "--aggressive-only restricts scope to the named ids"; fi

# 11. catalog must match what the code actually gates
if python3 - "$PWD/cfgscan2026.sh" <<'EOF'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"^AGG_CATALOG = \[(.*?)^\]", s, re.M | re.S)
cat = set(re.findall(r'^    \("([a-z0-9-]+)",', m.group(1), re.M))
used = set(re.findall(r'agg_ok\("([a-z0-9-]+)"\)', s)) | {"ftp-anon", "mqtt-anon"}
sys.exit(0 if cat == used else 1)
EOF
then ok "aggressive catalog matches implemented gates"; else bad "aggressive catalog matches implemented gates"; fi

echo
echo "==== $PASS passed, $FAIL failed ===="
[ $FAIL -eq 0 ]
