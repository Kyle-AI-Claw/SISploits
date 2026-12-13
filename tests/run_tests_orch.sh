#!/usr/bin/env bash
# orchestrate2026 smoke suite: compile, gated catalog vs implementation,
# documented flag vs parser, the plan shape (each sibling's own interface),
# gate refusal and approval, flag ownership, exit-code rules, reading each tool
# with its own field names, the four-step and MITRE mapping rules, and the
# no-terminal TUI fallback. Nothing here touches the network: the three sibling
# tools are replaced by stubs that write the files and JSON the real tools
# document.
set -u
cd "$(dirname "$0")/.." || exit 2
PASS=0; FAIL=0
WORK=$(mktemp -d "${TMPDIR:-/tmp}/orchtest.XXXXXX")
STUB="$WORK/stubs"
mkdir -p "$STUB"
ok()  { echo "[PASS] $1"; PASS=$((PASS+1)); }
bad() { echo "[FAIL] $1"; FAIL=$((FAIL+1)); }

# A PATH that holds the commands this wrapper and its stubs use (bash, python3,
# mktemp, cat, dirname, rm) plus ssh, and no sshpass, so the checks about the
# login dependency do not depend on what is installed on this host.
mkdir -p "$WORK/fakebin3"
for b in bash python3 ssh mktemp cat dirname rm; do
  if command -v "$b" >/dev/null; then ln -s "$(command -v "$b")" "$WORK/fakebin3/$b"; fi
done

# ---------------------------------------------------------------------------
# Stubs. Each writes the file names and JSON shape its real tool documents, so
# the orchestrator's readers are exercised against the documented interface.
# ---------------------------------------------------------------------------
cat > "$STUB/netmap2026.sh" <<'STUB1'
#!/usr/bin/env bash
exec python3 - "$@" <<'PY'
import json, os, sys, time
argv = sys.argv[1:]
out = "."
for i, a in enumerate(argv):
    if a == "--output-dir" and i + 1 < len(argv):
        out = argv[i + 1]
os.makedirs(out, exist_ok=True)
print("[*] probing hosts", file=sys.stderr)
print("[*] \x1b[32mcolour test\x1b[0m", file=sys.stderr)
sev = os.environ.get("STUB_SEV", "medium")
doc = {"meta": {"tool": "netmap2026", "version": "1.0.0-stub",
                "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                "counts": {sev: 1}},
       "agg": {"enabled": False, "only": [], "ran": []}, "discovery": {},
       "hosts": {"10.0.0.5": {"mac": "aa:bb:cc:dd:ee:01", "name": None,
                               "services": [{"port": 53, "service": "dns",
                                             "confidence": "confirmed"}],
                               "classification": {"label": "gateway"},
                               "oui": {"vendor": "Test"}}},
       "findings": [{"severity": sev, "category": "network",
                     "host": "10.0.0.5", "title": "DNS zone transfer accepted",
                     "detail": "AXFR answered with 4 records.",
                     "evidence": "SOA then 4 RRs", "fix": "Restrict AXFR.",
                     "agg_id": "dns-axfr"}]}
json.dump(doc, open(os.path.join(out, "netmap-report.json"), "w"), indent=1)
open(os.path.join(out, "netmap-hosts.txt"), "w").write(
    "# hosts that answered\n10.0.0.5, 53\n10.0.0.9:22\n10.0.0.30\n")
PY
STUB1

cat > "$STUB/cfgscan2026.sh" <<'STUB2'
#!/usr/bin/env bash
exec python3 - "$@" <<'PY'
import json, os, re, sys
argv = sys.argv[1:]
def val(flag):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
    return None
hosts_file, json_out, report = val("--hosts"), val("--json-out"), val("--report")
if "--credential-check" in argv:
    print("[*] credential module: approved, running", file=sys.stderr)
if "--auto-approve" in argv:
    print("[*] auto-approve received from the caller", file=sys.stderr)
hosts = []
try:
    for line in open(hosts_file, encoding="utf-8"):
        line = line.split("#")[0].strip()
        if not line:
            continue
        hosts.append(re.split(r"[,:]\s*", line)[0])
except OSError:
    pass
findings = [{"sev": os.environ.get("STUB_SEV", "high"), "cat": "privilege",
            "host": "local", "title": "setuid binary in a user-writable path",
            "detail": "world-writable directory holds a setuid binary.",
            "evidence": ["/opt/tools/runner mode 4755"],
            "fix": "Remove the setuid bit.", "agg": False, "agg_id": ""},
           {"sev": os.environ.get("STUB_SEV", "high"), "cat": "credentials",
            "host": "local", "title": "credential in a world-readable file",
            "detail": "default password stored in plaintext.",
            "evidence": ["/home/u/.env"], "fix": "Move to a secrets store.",
            "agg": False, "agg_id": ""},
           {"sev": "info", "cat": "patching", "host": "local",
            "title": "package newer than the scanned version",
            "detail": "no CVE claimed, inventory only.", "evidence": [],
            "fix": "", "agg": False, "agg_id": ""}]
doc = {"meta": {"tool": "cfgscan2026", "version": "1.0.0-stub",
                "date": "2026-12-11T06:00:00", "mode": "remote",
                "hosts": list(hosts),
                "counts": dict((s, sum(1 for f in findings if f["sev"] == s))
                               for s in ("high", "info")),
                "aggressive": {"enabled": False, "scope": "all",
                               "executed": []}},
       "cred": {"requested": True, "approved": True, "declined": False,
                "attempts": 1, "successes": 2, "channels": 2, "skipped": [],
                "successes_list": ["10.0.0.5:22 testpw/testpw (ssh)",
                                   "10.0.0.9:80 admin/admin (basic)"]},
       "agg": {"enabled": False, "only": [], "ran": []},
       "findings": findings}
json.dump(doc, open(json_out, "w"), indent=1)
open(report, "w").write("<html><body>stub</body></html>")
PY
STUB2

cat > "$STUB/vscan2026.sh" <<'STUB3'
#!/usr/bin/env bash
exec python3 - "$@" <<'PY'
import json, os, sys
argv = sys.argv[1:]
def val(flag):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
    return None
takes = {"--json-out", "--report", "--ssh-user", "--ssh-pass", "--ssh-key",
         "--ssh-port", "--ports", "--min-cvss", "--connect-timeout", "--since"}
target, json_out, report, user = "local", val("--json-out"), val("--report"), \
    val("--ssh-user")
i = 0
while i < len(argv):
    a = argv[i]
    if a.startswith("-"):
        i += 2 if a in takes else 1
        continue
    target = a
    break
print("[*] target %s" % target, file=sys.stderr)
if user:
    print("[*] authenticated scan as %s" % user, file=sys.stderr)
    if os.environ.get("STUB_LOGIN"):
        # the tool's own login record, for the check that this tool copies what
        # the tool said instead of claiming a login happened
        if target != "local":
            print("[*] Running SSH authenticated scan on %s..." % target,
                  file=sys.stderr)
            print("[x] SSH auth failed: Permission denied (publickey,password).",
                  file=sys.stderr)
        else:
            print("[*] local inventory, no login", file=sys.stderr)
sev = os.environ.get("STUB_SEV", "high")
findings = [{"cve": "CVE-2026-31431", "score": 9.1, "severity": sev,
             "vector": "AV:N/AC:L",
             "desc": "Remote code execution in the stub product.",
             "published": "2026-01-02", "refs": [], "kev": False,
             "kev_due": None, "kev_action": None, "ransomware": None,
             "product": "stubproduct", "version": "1.0", "host": target,
             "confidence": "confirmed", "evidence": ["banner read on 80"],
             "match_reason": "version prefix match",
             "fix_target": "upgrade stubproduct to 1.1", "srcs": ["stub"],
             # the field the real tool writes when the advisory bound is a git
             # commit id: membership cannot be computed from the version
             "membership": "unverified",
             # what an observation plugin recorded for this finding, in the plugin's
             # own words, including the ones that could not decide
             "plugins": [{"id": "stubproduct-version_identity",
                          "kind": "version_identity", "verdict": "match",
                          "evidence": "the program reports 1.0"}]}]
doc = {"tool": "vscan2026", "version": "1.0.0-stub",
       "generated": "2026-12-11T06:00:00", "target": target,
       "authenticated": bool(user), "feed_stats": {}, "cache_line": "stub",
       "membership_line": "Membership not computable for 1 finding (advisory "
                           "bounds are git commit ids): 1 reported as unverified",
       "plugin_line": "Plugin observations (read-only, this machine): 2 plugins in "
                       "the catalog, 1 applied to findings - settled by an authority 0, "
                       "could not decide 1",
       "services": [], "eol_lifecycle": [], "findings": findings,
       "counts": {"P0": 0, "P1": 1, "P2": 0, "P3": 0},
       "mitigation_plan": [{"action": "Upgrade stubproduct to 1.1",
                            "kind": "patch", "resolves": 1, "p0": 0, "p1": 1,
                            "max_cvss": 9.1, "weight": 9.1,
                            "cves": ["CVE-2026-31431"], "hosts": [target]}]}
json.dump(doc, open(json_out, "w"), indent=1)
open(report, "w").write("<html><body>stub</body></html>")
PY
STUB3

# ---------------------------------------------------------------------------
# The core is importable, so the mapping tables and the hosts-file rule can be
# checked as code, not as strings.
# ---------------------------------------------------------------------------
START=$(grep -n "cat > \"\$ORB_TMP\" <<'ORCH_PY_BUNDLE_2026'" orchestrate2026.sh | head -1 | cut -d: -f1)
END=$(grep -n '^ORCH_PY_BUNDLE_2026$' orchestrate2026.sh | head -1 | cut -d: -f1)
sed -n "$((START+1)),$((END-1))p" orchestrate2026.sh > "$WORK/core.py"

# 1. compile + version
if python3 -m py_compile "$WORK/core.py" 2>/dev/null && \
   ./orchestrate2026.sh --version | grep -q "orchestrate2026 v1.2.3"; then
  ok "core compiles; --version prints orchestrate2026 v1.2.3"
else bad "core compiles; --version prints orchestrate2026 v1.2.3"; fi

# 2. gated catalog matches the gates that are implemented
if python3 - "$WORK/core.py" <<'EOF'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
cat = set(re.findall(r'^    \("([a-z0-9-]+)",', s, re.M))
used = set(re.findall(r'agg_ok\("([a-z0-9-]+)"\)', s))
raise SystemExit(0 if cat and cat == used else 1)
EOF
then ok "gated catalog matches the gates that are implemented"
else bad "gated catalog matches the gates that are implemented"; fi

# 3a. every flag named in the usage block is accepted by the parser
if python3 - orchestrate2026.sh "$WORK/core.py" <<'EOF'
import re, subprocess, sys
script, core = sys.argv[1], sys.argv[2]
help_text = subprocess.run([sys.executable, core, "--help"],
                           capture_output=True, text=True).stdout
flags = set(re.findall(r'--([a-z-]+)', help_text))
header = re.search(r"# Usage:(.*?)# Outputs", open(script, encoding="utf-8").read(),
                   re.S).group(1)
named = set(re.findall(r"--([a-z-]+)", header))
missing = sorted(f for f in named if f not in flags)
if missing:
    print("documented but not accepted:", missing)
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "every flag named in the usage block is accepted by the parser"
else bad "every flag named in the usage block is accepted by the parser"; fi

# 3b. every accepted flag carries its own help text
if python3 - "$WORK/core.py" <<'EOF'
import re, sys
calls = re.findall(r"ap\.add_argument\(.*?\)\n", open(sys.argv[1],
                      encoding="utf-8").read(), re.S)
dead = [c for c in calls if "--" in c and "help=" not in c and "version=" not in c]
if dead:
    print("flags without help text:", dead)
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "every accepted flag carries its own help text"
else bad "every accepted flag carries its own help text"; fi

# 4. no inert flag: each accepted flag is either read directly or forwarded
#    through the ownership table
if python3 - "$WORK/core.py" <<'EOF'
import re, subprocess, sys
s = open(sys.argv[1], encoding="utf-8").read()
help_text = subprocess.run([sys.executable, sys.argv[1], "--help"],
                           capture_output=True, text=True).stdout
owner = {}
m = re.search(r"^FLAG_OWNER = \{(.*?)^\}", s, re.S | re.M)
for part in re.findall(r'"([a-z_]+)": "([a-z]+)"', m.group(1)):
    owner[part[0]] = part[1]
dead = []
for f in set(re.findall(r"--([a-z-]+)", help_text)):
    if f in ("help", "version"):
        continue
    dest = f.replace("-", "_")
    body = re.sub(r"^\s*ap\.add_argument\(.*?$", "", s, flags=re.M)
    if ("ARGS.%s" % dest) not in body and ("getattr(ARGS, \"%s\"" % dest) not in body \
            and dest not in owner:
        dead.append(f)
if dead:
    print("flags that are parsed but never used:", dead)
    raise SystemExit(1)
if not owner:
    print("no flag ownership table")
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "no flag is parsed without being used (directly or through the ownership table)"
else bad "no flag is parsed without being used (directly or through the ownership table)"; fi

# 5. flag ownership: a flag for a stage that is not running is refused
out=$(./orchestrate2026.sh --dry-run --stages cfgscan,report --sniff 5 2>&1)
if [ $? = 2 ] && echo "$out" | grep -q "belongs to stage netmap"; then
  ok "flag for a stage that is not running is refused (exit 2)"
else bad "flag for a stage that is not running is refused (exit 2)"; fi

# 6. value guards
a=$(./orchestrate2026.sh --dry-run --stage-timeout 0 2>&1); ra=$?
b=$(./orchestrate2026.sh --dry-run --max-targets -1 2>&1); rb=$?
c=$(./orchestrate2026.sh --dry-run --stages bogus 2>&1); rc=$?
d=$(./orchestrate2026.sh --dry-run --stages "" 2>&1); rd=$?
if [ "$ra" = 2 ] && [ "$rb" = 2 ] && [ "$rc" = 2 ] && [ "$rd" = 2 ]; then
  ok "--stage-timeout, --max-targets, an unknown stage and an empty --stages are refused"
else bad "--stage-timeout, --max-targets, an unknown stage and an empty --stages are refused"; fi

# 7. --dry-run prints the plan and writes nothing
rm -rf "$WORK/dry"
./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry" \
  > "$WORK/dry.txt" 2>&1
if [ ! -e "$WORK/dry/assess-report.json" ] && grep -q "nothing was executed" "$WORK/dry.txt"; then
  ok "--dry-run prints the plan and writes nothing"
else bad "--dry-run prints the plan and writes nothing"; fi

# 8. the plan uses each sibling's own documented interface
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry" \
      --no-color 2>&1)
if echo "$out" | grep -q "cfgscan2026.sh .*--hosts $WORK/dry/netmap-hosts.txt" &&
   echo "$out" | grep -q "netmap2026.sh .*--output-dir $WORK/dry" &&
   echo "$out" | grep -q "vscan2026.sh .*--no-color one run per target"; then
  ok "plan hands netmap's hosts file to cfgscan and states vscan runs once per target"
else bad "plan hands netmap's hosts file to cfgscan and states vscan runs once per target"; fi

# 9. forwarded flags appear in the plan only for the stages that run
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry2" \
      --stages netmap,report --sniff 4 2>&1)
if [ $? = 2 ]; then
  bad "forwarded flags reach only the stage that is running"
elif echo "$out" | grep -q "netmap2026.sh --sniff 4" && ! echo "$out" | grep -q "vscan2026.sh"; then
  ok "forwarded flags reach only the stage that is running"
else bad "forwarded flags reach only the stage that is running"; fi

# 10. missing sibling is refused
out=$(./orchestrate2026.sh --dry-run --tools-dir "$WORK/nodir" --stages netmap 2>&1)
if [ $? = 2 ] && echo "$out" | grep -q "is not in --tools-dir"; then
  ok "missing sibling script is refused (exit 2)"
else bad "missing sibling script is refused (exit 2)"; fi

# 11. gate refusal: nothing gated is forwarded and the run still continues
rm -rf "$WORK/gate1"
./orchestrate2026.sh --dry-run --no-tui --tools-dir "$STUB" \
  --output-dir "$WORK/gate1" --aggressive --authenticated-scan --credential-check \
  < /dev/null > "$WORK/gate1.txt" 2>&1
if grep -q "approval could not be collected" "$WORK/gate1.txt" && \
   ! grep -q "plan bash.*--auto-approve" "$WORK/gate1.txt" && \
   grep -q "plan bash" "$WORK/gate1.txt"; then
  ok "declined gate: no --auto-approve reaches the tools, the plan still prints"
else bad "declined gate: no --auto-approve reaches the tools, the plan still prints"; fi

# 12. gate approval: catalog printed, approval forwarded, audit records it.
#     A stub sshpass is put on PATH so the login is possible here: the host has
#     no sshpass, and the branch that reports a missing dependency is checked in
#     13f/13g, so this check does not depend on what is installed.
mkdir -p "$WORK/fakebin"
printf '#!/usr/bin/env bash\necho "stub sshpass"\n' > "$WORK/fakebin/sshpass"
chmod +x "$WORK/fakebin/sshpass"
rm -rf "$WORK/gate2"
PATH="$WORK/fakebin:$WORK/fakebin3" ./orchestrate2026.sh --no-tui --tools-dir "$STUB" \
  --output-dir "$WORK/gate2" \
  --aggressive --auto-approve --credential-check --authenticated-scan \
  > "$WORK/gate2.txt" 2>&1
if grep -q "gated catalog" "$WORK/gate2.txt" && \
   grep -q "netmap2026.sh --output-dir .*--aggressive --auto-approve" "$WORK/gate2.txt" &&
   grep -q "authenticated scan as testpw" "$WORK/gate2.txt" && \
   grep -q "visible in the process list" "$WORK/gate2.txt" && \
   python3 -c "
import json,sys
d=json.load(open('$WORK/gate2/assess-report.json'))
g=d['gate']
hand=[h for h in d['cred_handoff'] if h['used']]
sys.exit(0 if g['approved'] and g['ran'] and g['ran'][0]['id']=='auth-scan'
         and g['passthrough'] and hand and hand[0]['host']=='10.0.0.5' else 1)"; then
  ok "gate approval: forwarded as --auto-approve, and the audit records auth-scan ran"
else bad "gate approval: forwarded as --auto-approve, and the audit records auth-scan ran"; fi

# 13. the credential that the tool cannot use is reported, not used
if python3 -c "
import json,sys
d=json.load(open('$WORK/gate2/assess-report.json'))
lim=' '.join(d['limitations'])
sys.exit(0 if 'basic, not ssh' in lim else 1)"; then
  ok "a verified non-SSH credential is reported as unusable for an auth scan"
else bad "a verified non-SSH credential is reported as unusable for an auth scan"; fi

# 13b. the successes_list line is read with cfgscan's own format
if python3 - "$WORK/core.py" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
doc = {"cred": {"successes_list": ["10.0.0.5:22 testpw/testpw (ssh)",
                                   "10.0.0.9:80 admin/admin (basic)",
                                   "not a line"]}}
use, unused = core.verified_credentials(doc)
if len(use) != 1 or use[0]["host"] != "10.0.0.5" or use[0]["port"] != 22:
    raise SystemExit(1)
if len(unused) != 2:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "cfgscan's successes_list is parsed with its own format (ssh usable, basic not)"
else bad "cfgscan's successes_list is parsed with its own format (ssh usable, basic not)"; fi

# 13c. the login dependency is checked before a credential is handed over, so an
#      approved gate that cannot be executed here is not claimed as having run
if python3 - "$WORK/core.py" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
core.shutil.which = lambda n: "/usr/bin/ssh" if n == "ssh" else None
ok, why = core.login_dependency({"password": "x"})
if ok or "sshpass" not in why:
    raise SystemExit(1)
core.shutil.which = lambda n: "/usr/bin/ssh" if n == "ssh" else "/usr/bin/sshpass"
ok, why = core.login_dependency({"password": "x"})
if not ok:
    raise SystemExit(1)
core.shutil.which = lambda n: None
ok, why = core.login_dependency({"password": "x"})
if ok or "ssh is not installed" not in why:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "the login dependency is checked, and an approved gate that cannot run is not claimed as run"
else bad "the login dependency is checked, and an approved gate that cannot run is not claimed as run"; fi

# 13d. the SSH credential flags are behind the gate: without approval they are not
#      forwarded, and the plan says why
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry3" \
      --stages vscan,report --ssh-user ops --ssh-pass pw < /dev/null 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "ssh_scan gate is not approved" &&
   ! echo "$out" | grep -q -- "--ssh-user ops"; then
  ok "SSH credential flags are not forwarded without approval, and the plan says so"
else bad "SSH credential flags are not forwarded without approval, and the plan says so"; fi

# 13e. the login dependency is resolved before the flags are forwarded: key auth
#      needs only ssh, password auth needs sshpass (see the PATH set up above).
out=$(PATH="$WORK/fakebin3" ./orchestrate2026.sh --dry-run --tools-dir "$STUB" \
      --output-dir "$WORK/dry4" --stages vscan,report --ssh-user ops \
      --ssh-key /tmp/testkey --auto-approve 2>&1)
if echo "$out" | grep -q -- "--ssh-user ops" &&
   echo "$out" | grep -q -- "--ssh-key /tmp/testkey"; then
  ok "SSH key flags are forwarded when the gate is approved"
else bad "SSH key flags are forwarded when the gate is approved"; fi

# 13f. with the gate approved but sshpass missing, the password flags are not
#      forwarded and the plan says why
out=$(PATH="$WORK/fakebin3" ./orchestrate2026.sh --dry-run --tools-dir "$STUB" \
      --output-dir "$WORK/dry7" --stages vscan,report --ssh-user ops --ssh-pass pw \
      --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "sshpass, which is not installed" &&
   ! echo "$out" | grep -q -- "--ssh-pass pw"; then
  ok "password flags are not forwarded when sshpass is missing, and the plan says so"
else bad "password flags are not forwarded when sshpass is missing, and the plan says so"; fi

# 13g. the same in a run that writes a report: the gate is approved, the login
#      cannot happen here, so no gated id is claimed as executed and the report
#      says why
rm -rf "$WORK/gate4"
PATH="$WORK/fakebin3" ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/gate4" --stages vscan,report --ssh-user ops --ssh-pass pw \
  --auto-approve > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/gate4/assess-report.json'))
g=d['gate']
lim=' '.join(d['limitations'])
sys.exit(0 if g['approved'] and not g['ran'] and 'sshpass' in lim else 1)"; then
  ok "an approved gate that cannot be executed is not claimed as run, and the report says why"
else bad "an approved gate that cannot be executed is not claimed as run, and the report says why"; fi

# 13h. --aggressive alone is not inert: it opens the gate for the running stages
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry5" \
      --stages netmap,report --aggressive --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "plan .*netmap2026.sh .*--aggressive --auto-approve"; then
  ok "--aggressive opens the gate for the stages that are running"
else bad "--aggressive opens the gate for the stages that are running"; fi
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry6" \
      --stages netmap,report --aggressive < /dev/null 2>&1)
if [ $? = 0 ] && ! echo "$out" | grep -q "plan .*netmap2026.sh .*--aggressive"; then
  ok "--aggressive without approval runs nothing gated, and nothing is forwarded"
else bad "--aggressive without approval runs nothing gated, and nothing is forwarded"; fi

# 13i. a flag whose execution needs the tool's own typed approval counts as
#      requesting the gate: with --auto-approve the approval is forwarded so the
#      tool does not prompt, and without approval the run says it could not be
#      collected instead of approving it silently
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry10" \
      --stages cfgscan,report --credential-check --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "plan .*cfgscan2026.sh .*--credential-check .*--auto-approve"; then
  ok "a tool-gate flag is approved by --auto-approve and the approval is forwarded"
else bad "a tool-gate flag is approved by --auto-approve and the approval is forwarded"; fi
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry11" \
      --stages cfgscan,report --credential-check < /dev/null 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "approval could not be collected" &&
   ! echo "$out" | grep -q "plan .*--auto-approve"; then
  ok "a tool-gate flag without approval says approval could not be collected and approves nothing"
else bad "a tool-gate flag without approval says approval could not be collected and approves nothing"; fi

# 13j. approving does not widen scope: the approval is forwarded, but --aggressive
#      reaches a tool only when the user asked for it
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry12" \
      --stages cfgscan,report --credential-check --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "plan .*cfgscan2026.sh .*--credential-check .*--auto-approve" &&
   ! echo "$out" | grep -q "plan .*cfgscan2026.sh .*--aggressive"; then
  ok "the approval is forwarded without widening the tool's scope"
else bad "the approval is forwarded without widening the tool's scope"; fi

# 13k. the login outcome is the tool's own record: the stub prints its own login
#      line, and this tool copies what it said instead of claiming a login. A target
#      that is this host is stated as no login, because vscan2026.sh used the local
#      inventory there.
rm -rf "$WORK/login1"
printf '10.0.0.5\n' > "$WORK/hosts-login.txt"
STUB_LOGIN=1 PATH="$WORK/fakebin3" ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/login1" --stages vscan,report --hosts-file "$WORK/hosts-login.txt" \
  --max-targets 2 --ssh-user ops --ssh-key /tmp/testkey --auto-approve > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/login1/assess-report.json'))
runs=[r for s in d['stages'] if s['stage']=='vscan' for r in (s.get('runs') or [])]
remote=[r for r in runs if r['target']!='local']
local=[r for r in runs if r['target']=='local']
ok=bool(remote) and 'Permission denied' in (remote[0].get('login_outcome') or '')
ok=ok and bool(local) and not local[0].get('login_attempted')
ok=ok and 'no login' in (local[0].get('login_outcome') or '')
ok=ok and any(h.get('outcome') and 'Permission denied' in h['outcome']
              for h in d['cred_handoff'])
sys.exit(0 if ok else 1)"; then
  ok "the login outcome is copied from the tool's own output, and a local target is no login"
else bad "the login outcome is copied from the tool's own output, and a local target is no login"; fi
if grep -q "Login outcome (the tool's own record)" "$WORK/login1/assess-report.html" &&
   grep -q "Permission denied" "$WORK/login1/assess-report.html"; then
  ok "the report shows the login outcome per target and says whose record it is"
else bad "the report shows the login outcome per target and says whose record it is"; fi

# 13l. the known_hosts side effect of the login path is stated before anything runs
#      and in the report when a login is attempted
if ./orchestrate2026.sh --list-aggressive | grep -q "known_hosts"; then
  ok "the gated catalog states the known_hosts side effect"
else bad "the gated catalog states the known_hosts side effect"; fi
if python3 -c "
import json,sys
d=json.load(open('$WORK/login1/assess-report.json'))
lim=' '.join(d['limitations'])
sys.exit(0 if 'known_hosts' in lim and 'outside this tool' in lim else 1)"; then
  ok "a run that attempts a login states the known_hosts change outside its output dir"
else bad "a run that attempts a login states the known_hosts change outside its output dir"; fi

# 13m. the hosts view is built from every tool that recorded a host, not only from
#      netmap: a run that skipped the netmap stage still lists the hosts
printf '10.0.0.5\n' > "$WORK/hosts2.txt"
rm -rf "$WORK/h1"
./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" --output-dir "$WORK/h1" \
  --stages cfgscan,vscan,report --hosts-file "$WORK/hosts2.txt" > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/h1/assess-report.json'))
h=[x for x in d['hosts'] if x['host']=='10.0.0.5']
sys.exit(0 if h and 'cfgscan2026' in h[0]['sources']
         and 'vscan2026' in h[0]['sources'] and 'netmap2026' not in h[0]['sources']
         else 1)"; then
  ok "the hosts view lists hosts recorded by any tool, and names which tool saw them"
else bad "the hosts view lists hosts recorded by any tool, and names which tool saw them"; fi

# 13n. a target that is the same machine as the local one is stated as counted twice
printf '127.0.0.1\n' > "$WORK/hosts3.txt"
rm -rf "$WORK/h2"
./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" --output-dir "$WORK/h2" \
  --stages vscan,report --hosts-file "$WORK/hosts3.txt" > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/h2/assess-report.json'))
h=[x for x in d['hosts'] if x['host']=='127.0.0.1']
lim=' '.join(d['limitations'])
sys.exit(0 if h and h[0]['same_as_local'] and 'count the same system twice' in lim else 1)"; then
  ok "a loopback target is recorded as the same machine counted a second time"
else bad "a loopback target is recorded as the same machine counted a second time"; fi

# 13o. the credential route is only used when the tool being called can read it.
#      A tool that does not read VSCAN_SSH_PASS gets the command line, and the plan
#      says why, because a route the tool does not read would silently drop the
#      credential.
mkdir -p "$WORK/stubs_env"
cp "$STUB/netmap2026.sh" "$STUB/cfgscan2026.sh" "$WORK/stubs_env/"
cat > "$WORK/stubs_env/vscan2026.sh" <<'STUB4'
#!/usr/bin/env bash
exec python3 - "$@" <<'PY'
# A tool that documents the environment interface: it reads VSCAN_SSH_PASS when
# --ssh-pass is not given, and reports which route it actually saw.
import json, os, sys
argv = sys.argv[1:]
def val(flag):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
    return None
takes = {"--json-out", "--report", "--ssh-user", "--ssh-pass", "--ssh-key",
         "--ssh-port"}
target, json_out, report = "local", val("--json-out"), val("--report")
i = 0
while i < len(argv):
    a = argv[i]
    if a.startswith("-"):
        i += 2 if a in takes else 1
        continue
    target = a
    break
via_env = bool(os.environ.get("VSCAN_SSH_PASS"))
print("[*] credential route seen by the tool: %s"
      % ("environment" if via_env else ("command line" if val("--ssh-pass")
                                        else "none")), file=sys.stderr)
doc = {"tool": "vscan2026", "version": "2.2.1", "target": target,
       "credential_source": "environment variable VSCAN_SSH_PASS" if via_env else "",
       "findings": [], "counts": {}, "mitigation_plan": []}
if json_out:
    json.dump(doc, open(json_out, "w"), indent=1)
if report:
    open(report, "w").write("<html></html>")
PY
STUB4
chmod +x "$WORK/stubs_env/vscan2026.sh"
out=$(./orchestrate2026.sh --dry-run --tools-dir "$WORK/stubs_env" --output-dir "$WORK/dry20" \
      --stages vscan,report --ssh-user ops --ssh-pass pw --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "credential route: env (the tool reads VSCAN_SSH_PASS" &&
   ! echo "$out" | grep -q -- "--ssh-pass pw"; then
  ok "the environment route is used when the tool being called reads VSCAN_SSH_PASS"
else bad "the environment route is used when the tool being called reads VSCAN_SSH_PASS"; fi
out=$(./orchestrate2026.sh --dry-run --tools-dir "$STUB" --output-dir "$WORK/dry21" \
      --stages vscan,report --ssh-user ops --ssh-pass pw --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q "does not read VSCAN_SSH_PASS" &&
   echo "$out" | grep -q -- "--ssh-pass pw"; then
  ok "a tool that cannot read the variable falls back to the command line, and the plan says so"
else bad "a tool that cannot read the variable falls back to the command line, and the plan says so"; fi
out=$(./orchestrate2026.sh --dry-run --tools-dir "$WORK/stubs_env" --output-dir "$WORK/dry22" \
      --stages vscan,report --ssh-user ops --ssh-pass pw --credential-route argv \
      --auto-approve 2>&1)
if [ $? = 0 ] && echo "$out" | grep -q -- "--ssh-pass pw"; then
  ok "--credential-route argv keeps the command line even when the tool reads the variable"
else bad "--credential-route argv keeps the command line even when the tool reads the variable"; fi

# 13p. the environment route is delivered, not just planned: the stub reports what
#      it saw, and the report names the route and the process-list exposure
rm -rf "$WORK/route1"
./orchestrate2026.sh --no-tui -q --tools-dir "$WORK/stubs_env" --output-dir "$WORK/route1" \
  --stages vscan,report --ssh-user ops --ssh-pass pw --auto-approve > /dev/null 2>&1
if grep -q "credential route seen by the tool: environment" \
      "$(ls "$WORK/route1"/assess-run-*.log | head -1)" &&
   python3 -c "
import json,sys
d=json.load(open('$WORK/route1/assess-report.json'))
runs=[r for s in d['stages'] if s['stage']=='vscan' for r in (s.get('runs') or [])]
sys.exit(0 if runs and runs[0].get('credential_route')=='env'
         and not runs[0].get('credential_in_process_list') else 1)"; then
  ok "the credential reaches the tool through the environment, and the report names the route"
else bad "the credential reaches the tool through the environment, and the report names the route"; fi
if grep -q "<td>Credential route</td>" "$WORK/route1/assess-report.html"; then
  ok "the gate audit names the credential route used"
else bad "the gate audit names the credential route used"; fi

# 14. declined gate recorded in the report
if python3 -c "
import json,sys
d=json.load(open('$WORK/gate1/assess-report.json'))
sys.exit(0 if d['gate']['declined'] and not d['gate']['ran'] else 1)" 2>/dev/null; then
  ok "declined gate is recorded in the report (the run still wrote it)"
else
  # the declined run above was a dry run, so check the executed form
  rm -rf "$WORK/gate3"
  ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" --output-dir "$WORK/gate3" \
    --aggressive --credential-check --authenticated-scan < /dev/null > /dev/null 2>&1
  if python3 -c "
import json,sys
d=json.load(open('$WORK/gate3/assess-report.json'))
lim=' '.join(d['limitations'])
sys.exit(0 if d['gate']['declined'] and not d['gate']['ran'] and
         'gate was not approved' in lim else 1)"; then
    ok "declined gate: nothing gated ran, and the report says so"
  else bad "declined gate: nothing gated ran, and the report says so"; fi
fi

# 15. each tool is read with its own field names, and the combined counts equal
#     the tools' own findings
rm -rf "$WORK/fields"; STUB_SEV=info ./orchestrate2026.sh --no-tui -q \
  --tools-dir "$STUB" --output-dir "$WORK/fields" > /dev/null 2>&1
if [ $? = 0 ] && python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
c=d['counts']; b=d['counts_by_tool']
ok = (c=={'critical':0,'high':0,'medium':0,'low':0,'info':6} and
      b.get('netmap2026',{}).get('info')==1 and
      b.get('cfgscan2026',{}).get('info')==3 and
      b.get('vscan2026',{}).get('info')==2)
sys.exit(0 if ok else 1)"; then
  ok "combined counts match the three tools' own findings (exit 0, no HIGH)"
else bad "combined counts match the three tools' own findings (exit 0, no HIGH)"; fi

# 15b. each tool's version comes from its own document (vscan at the top level,
#      netmap and cfgscan inside meta)
if python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
tv=d['tool_versions']
sys.exit(0 if tv.get('netmap2026')=='1.0.0-stub' and tv.get('cfgscan2026')=='1.0.0-stub'
         and tv.get('vscan2026')=='1.0.0-stub' else 1)"; then
  ok "tool versions are read from each tool's own document"
else bad "tool versions are read from each tool's own document"; fi

# 16. exit code 1 when a HIGH is present in the combined report
STUB_SEV=high ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/fields2" > /dev/null 2>&1
if [ $? = 1 ]; then ok "exit code 1 when HIGH is present"; else bad "exit code 1 when HIGH is present"; fi

# 17. hosts file read with cfgscan's own rule (comment, ':' and ',' forms)
printf '# comment\n10.0.0.5, 53, 80\n10.0.0.9:22\n10.0.0.30\n' > "$WORK/hosts.txt"
if python3 - "$WORK/core.py" "$WORK/hosts.txt" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
got = core.parse_hosts_file(sys.argv[2])
want = [{"host": "10.0.0.5", "ports": [53, 80]},
        {"host": "10.0.0.9", "ports": [22]},
        {"host": "10.0.0.30", "ports": []}]
raise SystemExit(0 if got == want else 1)
EOF
then ok "hosts file is read with cfgscan2026.sh's own rule (comment, ':' and ',')"
else bad "hosts file is read with cfgscan2026.sh's own rule (comment, ':' and ',')"; fi

# 18. --max-targets cap is stated as a limitation, not applied silently
rm -rf "$WORK/cap"
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/cap" --stages cfgscan,vscan,report \
  --hosts-file "$WORK/hosts.txt" --max-targets 2 > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/cap/assess-report.json'))
lim=' '.join(d['limitations'])
sys.exit(0 if 'capped the list: 2 of 4' in lim else 1)"; then
  ok "--max-targets cap is stated in the report"
else bad "--max-targets cap is stated in the report"; fi

# 19. the four-step breakdown cannot invent a step
if python3 - "$WORK/core.py" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
f = {"tool": "cfgscan2026", "host": "local", "severity": "high",
     "category": "patching", "ref": "", "title": "package newer than version",
     "detail": "inventory only", "evidence": [], "fix": ""}
stage, basis = core.assign_stage(f)
if stage or basis == "":
    raise SystemExit(1)          # patching names no step: it stays unassigned
if "patching" not in core.ATTACK_NO_MAP:
    raise SystemExit(1)          # and it is named as a category with no mapping
if core.map_attack(f):
    raise SystemExit(1)          # nothing in its own text supports a technique
g = dict(f, category="privilege", title="setuid binary", detail="", evidence=[])
stage2, basis2 = core.assign_stage(g)
if stage2 != "Privilege escalation" or not basis2.startswith("term:"):
    raise SystemExit(1)
rows = core.map_attack(g)
if not rows or rows[0]["id"] not in core.ATTACK:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "a finding that names no step stays unassigned; the mapping table is used, not guessed"
else bad "a finding that names no step stays unassigned; the mapping table is used, not guessed"; fi

# 20. the four-step rows plus the unassigned list equal the findings
if python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
f=d['findings']; fs=d['four_step']; un=d['unassigned']
def fid(x): return '%s|%s|%s' % (x['tool'], x['host'], x['ref'] or x['title'][:60])
total=sum(len(v) for v in fs.values())+len(un)
patch=[x for x in f if x['category']=='patching']
net=[x for x in f if x['tool']=='netmap2026']
sys.exit(0 if total==len(f) and patch and fid(patch[0]) in un and net and fid(net[0]) in un
         and any(x['basis']=='term:setuid' for x in fs['Privilege escalation'])
         and fs['Initial access'] else 1)"; then
  ok "four-step rows plus unassigned equal the findings"
else bad "four-step rows plus unassigned equal the findings"; fi

# 21. MITRE table: every id is on the live matrix as checked on 2026-12-11, and
#     the retired T1562 numbering is not used
VERIFIED="T1190 T1078 T1078.001 T1078.003 T1078.004 T1110.001 T1110.003 T1552 T1552.001 T1552.003 T1552.004 T1212 T1046 T1040 T1590.002 T1595.002 T1548 T1548.001 T1548.003 T1068 T1611 T1098 T1098.004 T1136 T1547 T1543.002 T1505.003 T1053.003 T1021 T1021.004 T1021.002 T1071.003 T1005 T1602.001 T1041 T1048.003 T1685.004 T1685.006 T1686.003 T1600.001 T1486 T1498.002 T1499.002"
if python3 - "$WORK/core.py" "$VERIFIED" <<'EOF'
import importlib.util, re, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
verified = set(sys.argv[2].split())
if core.ATTACK_VERIFIED_ON != "2026-12-11":
    raise SystemExit(1)
used = set(core.ATTACK)
for table in (core.ATTACK_CAT, core.ATTACK_GATE, core.ATTACK_TERMS):
    used |= set(table.values())
if used - verified:
    print("ids not on the live matrix as checked:", sorted(used - verified))
    raise SystemExit(1)
for tid, (name, tactic) in core.ATTACK.items():
    if not name or not tactic:
        raise SystemExit(1)
s = open(sys.argv[1], encoding="utf-8").read()
if "T1562" in s:
    print("retired T1562 numbering used")
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "MITRE table: every id verified against the live matrix, none invented"
else bad "MITRE table: every id verified against the live matrix, none invented"; fi

# 22. the MITRE section states what a mapping is, the date checked, and the
#     categories with no mapping claimed
HTML="$WORK/fields/assess-report.html"
if grep -q "Offline table checked against the live ATT&CK matrix on 2026-12-11" "$HTML" &&
   grep -q "not evidence that an attacker did it" "$HTML" &&
   grep -q "no mapping claimed" "$HTML" &&
   (grep -q "T1548" "$HTML" || grep -q "No finding in this run matches the offline" "$HTML"); then
  ok "MITRE section states the check date, the interpretation rule, and the unmapped categories"
else bad "MITRE section states the check date, the interpretation rule, and the unmapped categories"; fi

# 22b. the MITRE section states the snapshot age and the agreed monthly cadence,
#      and a table past that cadence is called out as possibly stale instead of
#      presented as current. The table is never fetched, so age is the only honest
#      claim a run can make about it.
if python3 - "$WORK/core.py" "$WORK/stale" <<EOF
import argparse, importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
out = sys.argv[2]
os.makedirs(out, exist_ok=True)
core.ARGS = argparse.Namespace(quiet=True, hosts_file=None, tools_dir=None,
    output_dir=out, dry_run=False, report=None, json_out=None, csv_out=None,
    log=None, max_targets=20, stage_timeout=60, tui=False, no_tui=True,
    verbose=0, credential_route="env")
core.RUN["stages_list"] = ["report"]
core.RUN["findings"] = [{"tool": "netmap2026", "host": "10.0.0.5",
    "severity": "medium", "category": "services", "ref": "T1040",
    "title": "Telnet is open", "detail": "open", "fix": "close", "evidence": []}]
core.ATTACK_VERIFIED_ON = "2026-10-01"        # past the 31-day cadence
core.aggregate()
d = json.load(open(os.path.join(out, "assess-report.json")))
html = open(os.path.join(out, "assess-report.html"), encoding="utf-8").read()
if d["attack"]["age_days"] <= 31 or not d["attack"]["past_refresh_interval"]:
    raise SystemExit(1)
if "past the 31-day refresh interval" not in " ".join(d["limitations"]):
    raise SystemExit(1)
if "past the cadence, so ids and names may be stale" not in html:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "a MITRE table past its monthly cadence is reported as possibly stale, by age"
else bad "a MITRE table past its monthly cadence is reported as possibly stale, by age"; fi

if grep -q "refresh cadence 31 days" "$HTML" &&
   ! grep -q "past the cadence" "$HTML" &&
   python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
sys.exit(0 if d['attack']['verified_on']=='2026-12-11' and
         d['attack']['refresh_days']==31 and
         not d['attack']['past_refresh_interval'] else 1)"; then
  ok "a table within its cadence states its age without claiming staleness"
else bad "a table within its cadence states its age without claiming staleness"; fi

# 22c. what a tool could not decide stays undecided here: the tool's own honesty
#      lines and its per-finding membership state are carried verbatim into the
#      JSON, CSV and HTML, so the combined report cannot make a patch claim the
#      tool itself refused to make.
if python3 -c "
import csv, json, sys
out = '$WORK/fields'
d = json.load(open(out + '/assess-report.json'))
html = open(out + '/assess-report.html', encoding='utf-8').read()
lim = ' '.join(d['limitations'])
rows = list(csv.DictReader(open(out + '/assess-findings.csv', encoding='utf-8')))
vs = [f for f in d['findings'] if f['tool'] == 'vscan2026']
vr = [r for r in rows if r['tool'] == 'vscan2026']
if 'vscan2026: Membership not computable' not in lim: raise SystemExit(1)
if 'vscan2026: stub' not in lim: raise SystemExit(1)
if not vs or any(f.get('membership') != 'unverified' for f in vs): raise SystemExit(1)
if not vr or any(r['membership'] != 'unverified' for r in vr): raise SystemExit(1)
if any(r['membership'] for r in rows if r['tool'] != 'vscan2026'): raise SystemExit(1)
if 'not a proven upgrade path' not in html: raise SystemExit(1)
raise SystemExit(0)"; then
  ok "a tool's own membership claim reaches the JSON, CSV and HTML verbatim"
else bad "a tool's own membership claim reaches the JSON, CSV and HTML verbatim"; fi

# 22d. an observation plugin's own words are carried, not decided here: the plugin
#      honesty line joins the limitations, and each finding keeps the observation the
#      plugin recorded, as a JSON field, a CSV column and an HTML column.
if python3 -c "
import csv, json, sys
out = '$WORK/fields'
d = json.load(open(out + '/assess-report.json'))
html = open(out + '/assess-report.html', encoding='utf-8').read()
lim = ' '.join(d['limitations'])
rows = list(csv.DictReader(open(out + '/assess-findings.csv', encoding='utf-8')))
vs = [f for f in d['findings'] if f['tool'] == 'vscan2026']
vr = [r for r in rows if r['tool'] == 'vscan2026']
if 'vscan2026: Plugin observations' not in lim: raise SystemExit(1)
if not vs or not any(f.get('observation') == 'stubproduct-version_identity: match'
                     for f in vs): raise SystemExit(1)
if not vr or not any(r.get('observation') == 'stubproduct-version_identity: match'
                     for r in vr): raise SystemExit(1)
if any(r.get('observation') for r in rows if r['tool'] != 'vscan2026'):
    raise SystemExit(1)
if 'Observation (the tool' not in html: raise SystemExit(1)
raise SystemExit(0)"; then
  ok "a plugin observation and its honesty line reach the JSON, CSV and HTML verbatim"
else bad "a plugin observation and its honesty line reach the JSON, CSV and HTML verbatim"; fi

# 23. an empty step is stated as no evidence, not guessed
if grep -q "No evidence in this run supports this step" "$HTML" &&
   grep -q "Not assignable to a step" "$HTML"; then
  ok "empty steps are stated as no evidence observed"
else bad "empty steps are stated as no evidence observed"; fi

# 24. the report contains the required views
sec_missing=""
for sec in "Combined findings" "Remediation" "Gate audit" "Limitations" "Run log" "Hosts" "Four-step breakdown" "MITRE ATT&CK mapping"; do
  grep -q "$sec" "$HTML" || sec_missing=1
done
if [ -z "$sec_missing" ]; then ok "report contains the required views"; else bad "report contains the required views"; fi

# 24b. the report names the columns it says it has
if grep -q "<th>Basis</th>" "$HTML" && grep -q "<th>Why this step</th>" "$HTML" &&
   grep -q "<th>Stage</th>" "$HTML"; then
  ok "report tables name their columns (stage, basis, why this step)"
else bad "report tables name their columns (stage, basis, why this step)"; fi

# 24c. the gate audit names the login tool and whether it is available here
if grep -q "<td>Login tool</td>" "$HTML" && grep -q "vscan2026.sh logs in over ssh" "$HTML"; then
  ok "gate audit names the login tool used and its availability"
else bad "gate audit names the login tool used and its availability"; fi

# 24d. a four-step row names the finding it came from and the basis for the mapping
if python3 -c "
import json
d=json.load(open('$WORK/fields/assess-report.json'))
rows=[r for s in d['four_step'].values() for r in s]
exit(0 if rows and all(r.get('title') and r.get('basis') for r in rows) else 1)
"; then
  ok "four-step rows name the finding and the basis, so a mapping is traceable"
else bad "four-step rows name the finding and the basis, so a mapping is traceable"; fi

# 25. TUI: refused without a terminal, plain progress instead when not forced
out=$(./orchestrate2026.sh --tui --dry-run 2>&1)
if [ $? = 2 ] && echo "$out" | grep -q "needs a terminal"; then
  ok "--tui without a terminal is refused instead of pretending"
else bad "--tui without a terminal is refused instead of pretending"; fi
out=$(./orchestrate2026.sh --dry-run 2>&1)
if echo "$out" | grep -q "TUI not used (stdout is not a terminal)"; then
  ok "without a terminal it falls back to plain progress lines"
else bad "without a terminal it falls back to plain progress lines"; fi

# 26. the run log keeps each tool's own lines, even with -q
LOGF=$(ls "$WORK/fields"/assess-run-*.log 2>/dev/null | head -1)
if [ -n "$LOGF" ] &&
   grep -q "probing hosts" "$LOGF" &&
   grep -q "target local" "$LOGF" &&
   grep -q "colour test" "$LOGF" &&
   ! grep -q $'\x1b' "$LOGF"; then
  ok "the per-run log keeps each tool's own lines in order, colour codes stripped, and -q does not erase it"
else bad "the per-run log keeps each tool's own lines in order, colour codes stripped, and -q does not erase it"; fi

# 27. stage counts keep each tool's own counts field
if python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
st=[s for s in d['stages'] if s['stage']=='vscan'][0]
sys.exit(0 if st['counts'].get('P1')==2 and d['counts']['info']==6 else 1)"; then
  ok "stage counts keep each tool's own counts field (vscan's priority buckets)"
else bad "stage counts keep each tool's own counts field (vscan's priority buckets)"; fi

# 28. a skipped stage whose output already exists is read as input
rm -rf "$WORK/rebuild"
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/rebuild" > /dev/null 2>&1
LOG1=$(ls "$WORK/rebuild"/assess-run-*.log 2>/dev/null | head -1)
sleep 1
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" \
  --output-dir "$WORK/rebuild" --stages report > /dev/null 2>&1
LOG2=$(ls "$WORK/rebuild"/assess-run-*.log 2>/dev/null | tail -1)
if python3 -c "
import json,sys
d=json.load(open('$WORK/rebuild/assess-report.json'))
st={s['stage']: s for s in d['stages']}
sys.exit(0 if all(x in st for x in ('netmap','cfgscan','vscan')) and
         all('read from a prior run' in st[x]['status'] for x in ('netmap','cfgscan','vscan'))
         and d['counts']['info']==6 else 1)"; then
  ok "--stages report rebuilds the combined report from the prior outputs"
else bad "--stages report rebuilds the combined report from the prior outputs"; fi

# 28b. one log file per run: the rebuild wrote its own file, and each file holds
#      only its own run's lines. When the same file name is used twice (same second,
#      or --log given), the run says it appended instead of replacing.
if python3 - "$LOG1" "$LOG2" <<EOF
import glob, os, sys
files = sorted(glob.glob("$WORK/rebuild/assess-run-*.log"))
first, second = sys.argv[1], sys.argv[2]
if len(files) != 2 or not first or not second or first == second:
    raise SystemExit(1)
if not os.path.basename(first).startswith("assess-run-") or \
   not os.path.basename(second).startswith("assess-run-"):
    raise SystemExit(1)
t1 = open(first, encoding="utf-8").read()
t2 = open(second, encoding="utf-8").read()
if "probing hosts" not in t1 or "probing hosts" in t2:
    raise SystemExit(1)
if "read from a prior run" not in t2:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "one log file per run, and each file holds only its own run's lines"
else bad "one log file per run, and each file holds only its own run's lines"; fi
rm -rf "$WORK/logclash"
mkdir -p "$WORK/logclash"
printf '[00:00:00] run info a line from before this run\n' > "$WORK/logclash/assess-run.log"
./orchestrate2026.sh --no-tui -q --tools-dir "$STUB" --output-dir "$WORK/logclash" \
  --log "$WORK/logclash/assess-run.log" --stages report > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/logclash/assess-report.json'))
sys.exit(0 if 'appended' in ' '.join(d['limitations']) and
         d['paths']['log'].endswith('assess-run.log') else 1)" &&
   grep -q "a line from before this run" "$WORK/logclash/assess-run.log"; then
  ok "a log file that already exists is appended to, not replaced, and the report says so"
else bad "a log file that already exists is appended to, not replaced, and the report says so"; fi

# 29. per-target vscan runs are recorded, and the run that was invoked with the
#     credential is marked (the login outcome itself is vscan2026.sh's own record)
if python3 -c "
import json,sys
d=json.load(open('$WORK/gate2/assess-report.json'))
runs=[s for s in d['stages'] if s['stage']=='vscan'][0]['runs']
auth=[r for r in runs if r.get('cred_used')]
sys.exit(0 if len(runs)==2 and len(auth)==1 and auth[0]['target']=='10.0.0.5'
         and auth[0]['cred_used'] and not runs[0].get('cred_used') else 1)"; then
  ok "vscan runs once per target and records which run was invoked with a credential"
else bad "vscan runs once per target and records which run was invoked with a credential"; fi

# 30. per-tool outputs stay in the same directory as the combined report
if [ -f "$WORK/fields/cfgscan-report.json" ] && [ -f "$WORK/fields/netmap-hosts.txt" ] &&
   ls "$WORK/fields" | grep -q "^vscan-"; then
  ok "per-tool outputs stay next to the combined report"
else bad "per-tool outputs stay next to the combined report"; fi

# 31. --stage-timeout stops a tool that runs too long. The stop has to reach the
#     tool's own python process, not just the bash wrapper, so the recorded time
#     is the timeout and not the tool's own 20s; and because each tool writes its
#     report at the end of a run, a stopped run contributes nothing and the report
#     says that instead of counting it as "nothing found".
cat > "$STUB/slow.sh" <<'STUB4'
#!/usr/bin/env bash
echo "[*] starting, then waiting" >&2
sleep 20
STUB4
mkdir -p "$WORK/slowdir" && cp "$STUB/slow.sh" "$WORK/slowdir/vscan2026.sh"
cp "$STUB/netmap2026.sh" "$STUB/cfgscan2026.sh" "$WORK/slowdir/"
rm -rf "$WORK/slow"
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$WORK/slowdir" \
  --output-dir "$WORK/slow" --stage-timeout 2 > /dev/null 2>&1
if python3 -c "
import json,sys
d=json.load(open('$WORK/slow/assess-report.json'))
lim=' '.join(d['limitations'])
st=[s for s in d['stages'] if s['stage']=='vscan'][0]
runs=st['runs']
sys.exit(0 if runs and all(r['stopped']=='timeout' and not r['wrote_report']
                           and 2 <= r['seconds'] <= 8 for r in runs)
         and 'was stopped before it wrote' in lim
         and 'stopped by --stage-timeout (2s)' in lim
         and st['counts']=={} and st['status']=='2 targets run' else 1)"; then
  ok "the timeout stops the tool itself (not only the wrapper) and the report says a stopped run wrote nothing"
else bad "the timeout stops the tool itself (not only the wrapper) and the report says a stopped run wrote nothing"; fi
if pgrep -f '[s]leep 20' > /dev/null; then
  bad "no tool is left running after --stage-timeout stops it"
else ok "no tool is left running after --stage-timeout stops it"; fi

# 31b. a tool that ignores the stop signal is reported honestly as killed. The
#      stub has the same shape as the real tools (bash wrapper + python child),
#      and it writes its report only after the sleep, so if the group is killed
#      on time the late report never appears.
cat > "$STUB/stubborn.sh" <<'STUB5'
#!/usr/bin/env bash
python3 - "$@" <<'PY'
import signal, sys, time
signal.signal(signal.SIGTERM, lambda *a: None)
print("[*] ignoring the stop signal", file=sys.stderr)
time.sleep(8)
open(sys.argv[-1], "w").write("written late, after the stop\n")
PY
STUB5
mkdir -p "$WORK/stubdir" && cp "$STUB/stubborn.sh" "$WORK/stubdir/vscan2026.sh"
cp "$STUB/netmap2026.sh" "$STUB/cfgscan2026.sh" "$WORK/stubdir/"
rm -rf "$WORK/stubborn"
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$WORK/stubdir" \
  --output-dir "$WORK/stubborn" --stage-timeout 1 > /dev/null 2>&1
if [ -z "$(grep -l 'written late' "$WORK/stubborn"/* 2>/dev/null)" ] && python3 -c "
import json,sys
d=json.load(open('$WORK/stubborn/assess-report.json'))
lim=' '.join(d['limitations'])
st=[s for s in d['stages'] if s['stage']=='vscan'][0]
runs=st['runs']
sys.exit(0 if 'did not honour the stop signal, so the process group was killed' in lim
         and runs and all(r['killed'] and 5 <= r['seconds'] < 8 for r in runs)
         and st['counts']=={} else 1)"; then
  ok "a tool that ignores the stop signal is reported honestly as killed"
else bad "a tool that ignores the stop signal is reported honestly as killed"; fi

# 32. the report records where it wrote each output
if python3 -c "
import json,sys
d=json.load(open('$WORK/fields/assess-report.json'))
p=d['paths']
sys.exit(0 if all(k in p for k in ('html','json','csv','log')) and
         p['json'].endswith('assess-report.json') else 1)"; then
  ok "the report names its own output paths (html, json, csv, log)"
else bad "the report names its own output paths (html, json, csv, log)"; fi

# 32b. a tool that refuses something (its own exit 2) makes this run exit 2
mkdir -p "$WORK/refused"
cat > "$WORK/refused/vscan2026.sh" <<'STUB6'
#!/usr/bin/env bash
echo "[!] refused: credential check not approved" >&2
exit 2
STUB6
cp "$STUB/netmap2026.sh" "$STUB/cfgscan2026.sh" "$WORK/refused/"
rm -rf "$WORK/refusedout"
STUB_SEV=info ./orchestrate2026.sh --no-tui -q --tools-dir "$WORK/refused" \
  --output-dir "$WORK/refusedout" > /dev/null 2>&1
if [ $? = 2 ] && python3 -c "
import json,sys
d=json.load(open('$WORK/refusedout/assess-report.json'))
st=[s for s in d['stages'] if s['stage']=='vscan'][0]
sys.exit(0 if st['exit']==2 and d['exit_code']==2 else 1)"; then
  ok "a tool's own refusal (exit 2) is carried into this run's exit code"
else bad "a tool's own refusal (exit 2) is carried into this run's exit code"; fi

# 33. the TUI actually draws in a terminal (checked through a pseudo-terminal),
#     and the q guard is recorded while the report is still written
if command -v script > /dev/null; then
  script -qec "./orchestrate2026.sh --stages report --output-dir $WORK/rebuild" \
    /dev/null > "$WORK/tui.out" 2>&1
  clean=$(sed -e 's/\x1b\[[0-9;]*[A-Za-z]//g' "$WORK/tui.out")
  # the version is read from the tool, not written into the check
  VER=$(./orchestrate2026.sh --version | sed 's/^orchestrate2026 //')
  if echo "$clean" | grep -q "orchestrate2026 $VER — one-stop assessment" &&
     echo "$clean" | grep -q "stages: report" &&
     echo "$clean" | grep -q "exit code 0"; then
    ok "TUI draws the stage list and the log in a terminal"
  else bad "TUI draws the stage list and the log in a terminal"; fi
else
  ok "TUI draws the stage list and the log in a terminal (skipped: no script(1))"
fi

# 34. q is recorded instead of silently skipping: the stage-level guard names
#     the stage that did not run, and the target-level guard names the targets
#     that were not scanned. The report is still written either way.
rm -rf "$WORK/qtest"; mkdir -p "$WORK/qtest"
if python3 - "$WORK/core.py" "$STUB" "$WORK/qtest" <<'EOF'
import argparse, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
core.ARGS = argparse.Namespace(
    quiet=True, hosts_file=None, tools_dir=sys.argv[2], output_dir=sys.argv[3],
    dry_run=False, report=None, json_out=None, csv_out=None, log=None,
    max_targets=20, stage_timeout=60, tui=False, no_tui=True, verbose=0)
for dest in core.FLAG_OWNER:
    if not hasattr(core.ARGS, dest):
        setattr(core.ARGS, dest, None)
core.RUN["stages_list"] = ["netmap", "report"]
core.STOP.set()
code = core.pipeline()
lims = " ".join(core.RUN["limitations"])
if "stage netmap and anything after it did not run" not in lims:
    raise SystemExit(1)
if core.RUN["stages"]:
    raise SystemExit(1)          # nothing ran, so no stage row is claimed
d = json.load(open(sys.argv[3] + "/assess-report.json"))
if not d["paths"] or d["exit_code"] != 0 or d["findings"]:
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "q at the stage level names the stage that did not run and still writes the report"
else bad "q at the stage level names the stage that did not run and still writes the report"; fi

rm -rf "$WORK/qtest2"; mkdir -p "$WORK/qtest2"
printf '10.0.0.5\n10.0.0.9\n' > "$WORK/qhosts.txt"
if python3 - "$WORK/core.py" "$STUB" "$WORK/qtest2" "$WORK/qhosts.txt" <<'EOF'
import argparse, importlib.util, sys
spec = importlib.util.spec_from_file_location("core", sys.argv[1])
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
core.ARGS = argparse.Namespace(
    quiet=True, hosts_file=sys.argv[4], tools_dir=sys.argv[2],
    output_dir=sys.argv[3], dry_run=False, report=None, json_out=None,
    csv_out=None, log=None, max_targets=20, stage_timeout=60, tui=False,
    no_tui=True, verbose=0)
for dest in core.FLAG_OWNER:
    if not hasattr(core.ARGS, dest):
        setattr(core.ARGS, dest, None)
core.RUN["stages_list"] = ["vscan", "report"]
seen = []
def fake_run_one(stage, argv, label, env=None):
    # the first target runs, then q is pressed before the second one
    seen.append(label)
    if len(seen) == 1:
        core.STOP.set()
    return 0, 0.0, "q", False
core.run_one = fake_run_one
core.pipeline()
lims = " ".join(core.RUN["limitations"])
if "the remaining targets were not scanned" not in lims:
    raise SystemExit(1)
if len(seen) != 1:
    raise SystemExit(1)
if core.RUN["stages"][0]["status"] != "1 targets run":
    raise SystemExit(1)
raise SystemExit(0)
EOF
then ok "q during a run stops the remaining targets and is recorded"
else bad "q during a run stops the remaining targets and is recorded"; fi

echo
echo "checks: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ] || exit 1
