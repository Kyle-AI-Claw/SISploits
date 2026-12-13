#!/usr/bin/env bash
# =============================================================================
# orchestrate2026.sh — TUI-driven one-stop assessment runner
#
# Script 4 of 4 in the SISploits defensive family (see DeveloperNotes.txt):
#   1. vscan2026.sh   — CVE vulnerability scanner
#   2. cfgscan2026.sh — configuration / best-practices scanner
#   3. netmap2026.sh  — network discovery and mapping
#   4. orchestrate2026.sh — THIS: walks the user through a full assessment and
#                            runs the other three in the backend
#
# What it does: runs netmap2026.sh first, hands the hosts it recorded to
#   cfgscan2026.sh, then runs vscan2026.sh on this host plus every host that
#   answered a probe. It shows what each tool is reporting as it arrives, and
#   at the end writes one combined assessment report: findings, remediations,
#   MITRE ATT&CK mapping, and a four-step breakdown of the findings
#   (initial access, privilege escalation, persistence, payload operation).
#
# This tool sends nothing on the network itself. Every packet is sent by the
# three tools it calls, under their own rules and their own gates. It has one
# two gated actions of its own: passing a credential that cfgscan2026.sh already
# verified to vscan2026.sh, and forwarding the SSH credential flags given to this
# tool. Both need typed APPROVE (or --auto-approve), because logging in creates a
# session and writes an authentication log entry on the target — the only step in
# the family that changes state on a device.
#
# Usage:
#   ./orchestrate2026.sh                        # full assessment, TUI
#   ./orchestrate2026.sh --no-tui               # plain progress, same pipeline
#   ./orchestrate2026.sh --dry-run              # print the plan, run nothing
#   ./orchestrate2026.sh --stages netmap,cfgscan,report
#   ./orchestrate2026.sh --stages report        # rebuild the report from prior
#                                               # outputs already in --output-dir
#   ./orchestrate2026.sh --iface <interface> --subnet 198.51.110.0/24 --tls
#   ./orchestrate2026.sh --credential-check     # opt in (approval still needed)
#   ./orchestrate2026.sh --credential-route env # password via VSCAN_SSH_PASS
#                                               # (out of the process list); falls
#                                               # back to argv when the tool does
#                                               # not read the variable, and says so
#   ./orchestrate2026.sh --authenticated-scan    # gated: pass verified creds to
#                                               # vscan2026.sh for an auth scan
#   ./orchestrate2026.sh --list-aggressive       # this tool's own gated catalog
#   ./orchestrate2026.sh --aggressive --auto-approve
#   ./orchestrate2026.sh --report out.html --json-out out.json
#
# Outputs (in --output-dir, default ./assess_out):
#   assess-report.json     combined structured result
#   assess-report.html     combined assessment report
#   assess-findings.csv    one row per finding across the three tools
#   assess-run-<run id>.log  the run log: one file per run, so the evidence of one
#                            run is not mixed with another's (--log overrides it)
#   plus each tool's own files in the same directory (netmap-*, cfgscan-*,
#   vscan-*) so a single run leaves the per-tool reports next to the combined
#   one.
#
# Requirements: python3 (stdlib only), bash. No network library beyond the
#               standard library. The three sibling scripts must be in the same
#               directory (or given with --tools-dir).
# Exit codes  : 0 = no HIGH/CRITICAL in the combined assessment,
#               1 = HIGH/CRITICAL present, 2 = error, refused input, or a flag
#               that would have done nothing.
# =============================================================================

ORB_TMP=$(mktemp "${TMPDIR:-/tmp}/orchestrate2026.XXXXXX.py") || exit 2
trap 'rm -f "$ORB_TMP"' EXIT INT TERM

cat > "$ORB_TMP" <<'ORCH_PY_BUNDLE_2026'
#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# orchestrate2026 core — assessment runner + combined report
#
# Reads nothing from the network. Runs the three sibling tools as subprocesses,
# reads the JSON each one writes, and produces one combined view.
# ---------------------------------------------------------------------------
import argparse
import csv
import html as HP
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

APP_NAME = "orchestrate2026"
APP_VER = "1.2.3"

SIBLINGS = {"netmap": "netmap2026.sh", "cfgscan": "cfgscan2026.sh",
            "vscan": "vscan2026.sh"}
STAGES_ALL = ("netmap", "cfgscan", "vscan", "report")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}

# ---------------------------------------------------------------------------
# Gated catalog. One action belongs to this tool, and it is the only one in
# the family that is not read-only on the target. Each tool keeps its own
# catalog; --aggressive flags for the siblings are forwarded, and each tool
# validates the ids it runs.
# ---------------------------------------------------------------------------
AGG_CATALOG = [
    ("auth-scan", "Hand a credential cfgscan2026.sh already verified to "
                  "vscan2026.sh for an authenticated scan",
     "Authentication is state-touching on the target: a successful login "
     "creates a session and writes an authentication log entry on the "
     "device, and can trip lockout counters. The first contact also writes "
     "the target's host key to ~/.ssh/known_hosts, outside this tool's "
     "output directory. Credentials passed on a "
     "command line are visible in the process list. Runs only with "
     "--authenticated-scan AND typed APPROVE (or --auto-approve), and only "
     "for a credential cfgscan2026.sh actually verified."),
    ("ssh_scan", "Log in to a target with the SSH flags given to this tool "
                 "(--ssh-user / --ssh-pass / --ssh-key), for vscan2026.sh's "
                 "authenticated inventory",
     "The same state-touching action as auth-scan, but with a credential the "
     "user supplied instead of one cfgscan2026.sh verified: a login creates a "
     "session and writes an authentication log entry, and a wrong password can "
     "trip lockout counters. Passwords on a command line are visible in the "
     "process list, so --ssh-key is preferred. Forwarded only with the gate "
     "open (typed APPROVE or --auto-approve); without approval the flags are "
     "not passed and the target is scanned unauthenticated."),
]
AGG_IDS = [c[0] for c in AGG_CATALOG]
AGG_NAMES = {c[0]: c[1] for c in AGG_CATALOG}
AGG_IMPACT = {c[0]: c[2] for c in AGG_CATALOG}
SSH_CRED_DESTS = ("ssh_user", "ssh_pass", "ssh_key")

ARGS = None
AGG = {"enabled": False, "only": [], "ran": [], "requested": False,
       "approved": False, "declined": False, "auto_approve": False,
       "passthrough": []}

RUN = {"stages": [], "events": [], "findings": [], "hosts": [],
       "combined_counts": {}, "by_tool": {}, "attack_rows": [],
       "four_step": {}, "remediation": [], "limitations": [],
       "tool_versions": {}, "gate": AGG, "exit_code": 0,
       "cred_handoff": [], "cred_route": {}, "login_lines": [],
       "approval_collected_by": "", "started": time.time(),
       "run_id": time.strftime("%Y%m%d-%H%M%S")}

EVENTS = queue.Queue()


def agg_ok(check_id):
    """True only when the gate was approved and this id is in scope. Requesting
    a gated action is not the same as approving it: without approval nothing
    gated runs, and the report says so. Recording that it ran is a separate step
    (mark_ran), so an approved action that could not be executed — a missing
    dependency, for example — is not claimed as having run."""
    if not AGG["approved"] or check_id not in AGG_IDS:
        return False
    if AGG["only"] and check_id not in AGG["only"]:
        return False
    return True


def mark_ran(check_id, note=""):
    """Record a gated id as carried out by this run. The note names what this run
    actually did (forwarded a credential, handed over flags): whether the login
    succeeded is the sibling tool's own record, not this run's claim."""
    for a in AGG["ran"]:
        if a["id"] == check_id:
            if note and note not in a.get("note", ""):
                a["note"] = "%s; %s" % (a.get("note", ""), note) if a.get("note") else note
            return
    AGG["ran"].append({"id": check_id, "name": AGG_NAMES[check_id], "note": note})


def add_limit(text):
    if text not in RUN["limitations"]:
        RUN["limitations"].append(text)
    emit("run", "limit", text)


def emit(stage, kind, text):
    """Record the event in the run log. -q only stops it from being echoed:
    the log still keeps what each tool said."""
    ev = {"t": time.strftime("%H:%M:%S"), "stage": stage, "kind": kind,
          "text": text}
    RUN["events"].append(ev)
    EVENTS.put(ev)
    if not (ARGS and ARGS.quiet) and not RUN["interactive"]:
        print("[%s] %s %s" % (ev["t"], stage or "run", text), flush=True)
    return ev


def sev_norm(value):
    s = str(value or "").strip().lower()
    return s if s in SEV_ORDER else "info"


def find_version(doc):
    return str(doc.get("version") or (doc.get("meta") or {}).get("version") or
               doc.get("app_version") or "")


# ---------------------------------------------------------------------------
# Flag ownership. A flag that belongs to a stage which is not running would do
# nothing, so the run is refused instead of quietly ignoring it.
# ---------------------------------------------------------------------------
FLAG_OWNER = {
    "iface": "netmap", "subnet": "netmap", "preset": "netmap",
    "exclude": "netmap", "include_docker": "netmap", "sniff": "netmap",
    "ping": "netmap", "dns": "netmap", "mdns": "netmap", "ssdp": "netmap",
    "lldp": "netmap", "tls": "netmap", "fingerprint": "netmap",
    "arp": "netmap", "no_scope_limit": "netmap", "rate": "netmap",
    "max_probes": "netmap", "max_time": "netmap", "max_hosts": "netmap",
    "max_ports": "netmap",
    "hosts_file": "cfgscan", "credential_check": "cfgscan",
    "max_attempts": "cfgscan",
    "max_attempts_total": "cfgscan", "delay": "cfgscan",
    "include_root": "cfgscan",
    "ssh_user": "vscan", "ssh_pass": "vscan", "ssh_key": "vscan",
    "ssh_port": "vscan", "min_cvss": "vscan", "quick": "vscan",
    "update_inc": "vscan", "since": "vscan", "authenticated_scan": "vscan",
    "no_color": "shared", "ports": "shared", "timeout": "shared",
}


def print_catalog():
    print("orchestrate2026 gated catalog (nothing here runs unless the gate "
          "is open):")
    for cid, name, impact in AGG_CATALOG:
        print("  %-11s %s" % (cid, name))
        print("      impact: %s" % impact)
    print("The sibling tools keep their own catalogs; run "
          "./netmap2026.sh --list-aggressive and ./cfgscan2026.sh "
          "--list-aggressive for theirs. This tool forwards --aggressive and "
          "--aggressive-only to the tools that are running, and each tool "
          "validates the ids it executes.")


def approve_gate():
    """Print the catalog and the risk, then require typed APPROVE (or
    --auto-approve). Declining does not stop the run: the gated part simply
    does not run, and the report says so."""
    print_catalog()
    print("", file=sys.stderr)
    print(GATE_PHRASE, file=sys.stderr)
    print("", file=sys.stderr)
    print("Approval is for this tool's own actions only (the credential handoff",
          "and the SSH flags). The sibling tools' gated work is listed in their "
          "own reports.", file=sys.stderr)
    print("", file=sys.stderr)
    if AGG["auto_approve"]:
        print("[*] --auto-approve supplied: proceeding (disclosed in the "
              "report).", file=sys.stderr)
        AGG["approved"] = True
        RUN["approval_collected_by"] = "--auto-approve"
        return True
    try:
        resp = input("Type APPROVE to continue, anything else to skip: ")
    except (EOFError, KeyboardInterrupt):
        resp = ""
    AGG["approved"] = (resp.strip() == "APPROVE")
    if AGG["approved"]:
        RUN["approval_collected_by"] = "typed APPROVE"
    else:
        AGG["declined"] = True
    return AGG["approved"]

# ---------------------------------------------------------------------------
# Which flags are forwarded to which tool. Only flags the user actually gave
# are forwarded; a flag for a stage that is not running is refused, because it
# would otherwise be silently ignored.
# ---------------------------------------------------------------------------
FORWARD = {
    "netmap": [("iface", "--iface"), ("subnet", "--subnet"),
               ("preset", "--preset"), ("ports", "--ports"),
               ("exclude", "--exclude"), ("include_docker",
                                          "--include-docker"),
               ("sniff", "--sniff"), ("max_probes", "--max-probes"),
               ("max_time", "--max-time"), ("max_hosts", "--max-hosts"),
               ("max_ports", "--max-ports"), ("timeout", "--timeout"),
               ("rate", "--rate"),
               ("ping", "--ping"), ("arp", "--arp"), ("dns", "--dns"),
               ("mdns", "--mdns"), ("ssdp", "--ssdp"), ("lldp", "--lldp"),
               ("tls", "--tls"), ("fingerprint", "--fingerprint"),
               ("no_scope_limit", "--no-scope-limit"),
               ("no_color", "--no-color")],
    "cfgscan": [("hosts_file", "--hosts"), ("ports", "--ports"),
                ("credential_check", "--credential-check"),
                ("max_attempts", "--max-attempts"),
                ("max_attempts_total", "--max-attempts-total"),
                ("delay", "--delay"), ("timeout", "--timeout"),
                ("no_color", "--no-color"), ("include_root", "--include-root")],
    "vscan": [("ssh_user", "--ssh-user"), ("ssh_pass", "--ssh-pass"),
              ("ssh_key", "--ssh-key"), ("ssh_port", "--ssh-port"),
              ("ports", "--ports"), ("timeout", "--connect-timeout"),
              ("min_cvss", "--min-cvss"), ("quick", "--quick"),
              ("update_inc", "--update-inc"), ("no_color", "--no-color"),
              ("since", "--since")],
}
GATED_STAGES = ("netmap", "cfgscan")
# Flags whose execution on the tool needs that tool's own typed approval. Passing
# one on means the tool will prompt, so this tool counts it as requesting the
# gate: with --auto-approve the approval is collected here and forwarded,
# otherwise the tool's own prompt is what decides.
TOOL_GATE_FLAGS = {"credential_check": "cfgscan"}

GATE_PHRASE = ("This run is a read-only assessment. Nothing here writes to a "
               "target or changes state on a device, except the gated login "
               "actions: handing a credential cfgscan2026.sh verified to "
               "vscan2026.sh, and the SSH credential flags given to this tool. "
               "Both need approval, and a login creates a session and an "
               "authentication log entry on the target.")

# Which of the forwarded flags take a value. The rest are switches.
FWD_VALUE = {"iface", "subnet", "preset", "ports", "exclude", "sniff",
            "max_probes", "max_time", "max_hosts", "max_ports", "timeout",
            "rate", "max_attempts", "max_attempts_total", "delay", "ssh_user",
            "ssh_pass", "ssh_key", "ssh_port", "min_cvss", "since"}


def credential_route(path):
    """Which route the tool being called can accept for a password. The
    environment route only exists when that script reads VSCAN_SSH_PASS; a route
    the tool does not read would silently drop the credential, so the fallback is
    the command line, and the report names which route was used."""
    if getattr(ARGS, "credential_route", "env") == "argv":
        return "argv", "the user asked for the command line"
    try:
        src = open(path, encoding="utf-8", errors="replace").read()
    except OSError as e:
        return "argv", "the tool script could not be read (%s)" % e
    if "VSCAN_SSH_PASS" in src:
        return "env", "the tool reads VSCAN_SSH_PASS, so the password is not put " \
                      "on the command line"
    return "argv", "the tool being called does not read VSCAN_SSH_PASS, so the " \
                    "password goes on the command line"


def add_forward_args(ap):
    """Flags belong to a stage. They are forwarded only when that stage runs;
    using one while its stage is skipped is refused rather than ignored."""
    for dest, owner in sorted(FLAG_OWNER.items()):
        if dest in ("hosts_file", "authenticated_scan", "no_color"):
            continue          # defined above, with their own help text
        flag = "--" + dest.replace("_", "-")
        target = "the tools" if owner == "shared" else "the %s stage" % owner
        if dest in FWD_VALUE:
            ap.add_argument(flag, dest=dest, default=None, metavar="VALUE",
                            help="forwarded to %s" % target)
        else:
            ap.add_argument(flag, dest=dest, action="store_true", default=None,
                            help="forwarded to %s" % target)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog="orchestrate2026.sh",
        description="TUI-driven one-stop assessment: runs netmap2026.sh, "
                    "hands its hosts to cfgscan2026.sh, then runs "
                    "vscan2026.sh on this host and the hosts that answered, "
                    "and writes one combined report.")
    ap.add_argument("--stages", default="netmap,cfgscan,vscan,report",
                    help="comma list of stages: netmap,cfgscan,vscan,report "
                         "(report always runs; a skipped stage whose output "
                         "already exists in --output-dir is read as input)")
    ap.add_argument("--tools-dir", default=None,
                    help="directory holding netmap2026.sh, cfgscan2026.sh "
                         "and vscan2026.sh (default: this script's directory)")
    ap.add_argument("--output-dir", default="./assess_out",
                    help="where the combined report and each tool's own files "
                         "are written (default ./assess_out)")
    ap.add_argument("--hosts-file", default=None,
                    help="existing netmap-style hosts file to hand to "
                         "cfgscan2026.sh instead of running the netmap stage")
    ap.add_argument("--report", default=None, help="combined HTML report path")
    ap.add_argument("--json-out", default=None, help="combined JSON path")
    ap.add_argument("--csv-out", default=None, help="combined findings CSV")
    ap.add_argument("--log", default=None,
                    help="run log path (default: one file per run, "
                         "assess-run-<run id>.log in --output-dir)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the plan (exact commands) and run nothing")
    ap.add_argument("--tui", action="store_true",
                    help="force the TUI; refused if there is no terminal")
    ap.add_argument("--no-tui", action="store_true",
                    help="plain progress lines instead of the TUI")
    ap.add_argument("--no-color", action="store_true",
                    help="forwarded to each running tool; without it the "
                         "tools' colour codes are stripped here anyway, because "
                         "their output is read as text")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="do not echo the tools' progress lines (the run log "
                         "still records them)")
    ap.add_argument("-v", "--verbose", action="count", default=0,
                    help="include the full run log in the HTML report instead "
                         "of the last 200 lines")
    ap.add_argument("--stage-timeout", type=int, default=600,
                    help="wall-clock limit per tool run, seconds "
                         "(default 600; 0 or negative is refused)")
    ap.add_argument("--credential-route", choices=("env", "argv"), default="env",
                    help="how a password reaches vscan2026.sh: the environment "
                         "(VSCAN_SSH_PASS, kept out of the process list) or the "
                         "command line (visible in the process list). The "
                         "environment route is used only when the tool actually "
                         "reads that variable; otherwise the run falls back to "
                         "argv and says so, because a route the tool does not "
                         "read would silently drop the credential")
    ap.add_argument("--max-targets", type=int, default=20,
                    help="cap on vscan2026.sh runs (default 20; 0 or "
                         "negative is refused)")
    # gate
    ap.add_argument("--aggressive", action="store_true",
                    help="open the gate for the sibling tools that are "
                         "running (forwarded; each tool validates its own ids)")
    ap.add_argument("--aggressive-only", metavar="IDS", default=None,
                    help="comma list of gated ids to forward")
    ap.add_argument("--auto-approve", action="store_true",
                    help="skip the typed APPROVE (danger still disclosed in "
                         "the report); use only where authorized")
    ap.add_argument("--list-aggressive", action="store_true",
                    help="print this tool's gated catalog and exit")
    ap.add_argument("--authenticated-scan", action="store_true",
                    help="gated id auth-scan: pass a credential cfgscan2026.sh "
                         "verified to vscan2026.sh (login on the target)")
    ap.add_argument("--version", action="version",
                    version="%s v%s" % (APP_NAME, APP_VER))
    add_forward_args(ap)
    global ARGS
    ARGS = ap.parse_args(argv)

    stages = [s.strip() for s in ARGS.stages.split(",") if s.strip()]
    if not stages:
        print("refused: --stages is empty", file=sys.stderr)
        raise SystemExit(2)
    bad = [s for s in stages if s not in STAGES_ALL]
    if bad:
        print("refused: unknown stage(s): %s (valid: %s)"
              % (", ".join(bad), ",".join(STAGES_ALL)), file=sys.stderr)
        raise SystemExit(2)
    if ARGS.stage_timeout <= 0:
        print("refused: --stage-timeout must be positive", file=sys.stderr)
        raise SystemExit(2)
    if ARGS.max_targets <= 0:
        print("refused: --max-targets must be positive", file=sys.stderr)
        raise SystemExit(2)
    if ARGS.aggressive:
        # --aggressive alone must do something: it opens the gate for the stages
        # that are running. Without approval nothing gated runs.
        AGG["enabled"] = True
        AGG["requested"] = True
    if ARGS.aggressive_only:
        want = [x.strip() for x in ARGS.aggressive_only.split(",")
                if x.strip()]
        if not want:
            print("refused: --aggressive-only is empty", file=sys.stderr)
            raise SystemExit(2)
        ARGS.aggressive_only = want
        AGG["only"] = want
        AGG["enabled"] = True
        AGG["requested"] = True
    if ARGS.authenticated_scan:
        AGG["requested"] = True
        AGG["enabled"] = True
    RUN["ssh_flags"] = [d for d in SSH_CRED_DESTS if getattr(ARGS, d, None)]
    if RUN["ssh_flags"]:
        # a login on the target is the gated action, so these flags request the
        # gate too; they are forwarded only when it is approved
        AGG["requested"] = True
        AGG["enabled"] = True
    for dest, owner in TOOL_GATE_FLAGS.items():
        if getattr(ARGS, dest, None) and owner in stages:
            AGG["requested"] = True
            AGG["enabled"] = True
    if ARGS.auto_approve and not (AGG["requested"]):
        print("[!] --auto-approve given with no gated action; nothing was "
              "approved", file=sys.stderr)
    AGG["auto_approve"] = bool(ARGS.auto_approve)

    # flag-ownership guard: a flag belonging to a stage that is not running
    # would do nothing, so the run is refused instead of quietly ignoring it
    for dest, owner in FLAG_OWNER.items():
        val = getattr(ARGS, dest, None)
        if val in (None, "", [], False, 0):
            continue
        if dest == "hosts_file":
            if "cfgscan" not in stages and "vscan" not in stages:
                print("refused: --hosts-file would do nothing because neither "
                      "cfgscan nor vscan is running (--stages %s)"
                      % ",".join(stages), file=sys.stderr)
                raise SystemExit(2)
            continue
        if owner == "shared":
            continue
        if owner not in stages:
            print("refused: --%s belongs to stage %s, which is not running "
                  "(--stages %s)" % (dest.replace("_", "-"), owner,
                                     ",".join(stages)), file=sys.stderr)
            raise SystemExit(2)
    RUN["stages_list"] = stages
    return stages


def tool_path(stage):
    """The core runs from a temp file, so the tools directory comes from the
    wrapper (--tools-dir, or ORB_DIR set by the bash line)."""
    base = ARGS.tools_dir or os.environ.get("ORB_DIR") or os.getcwd()
    return os.path.join(base, SIBLINGS[stage])


def build_plan():
    """Exact commands the run would use. --dry-run prints this and stops."""
    plan = []
    out = ARGS.output_dir
    for stage in RUN["stages_list"]:
        if stage == "report":
            continue
        argv = ["bash", tool_path(stage)]
        if not os.path.exists(argv[1]):
            print("refused: %s is not in --tools-dir (%s)"
                  % (SIBLINGS[stage], argv[1]), file=sys.stderr)
            raise SystemExit(2)
        skipped_ssh = []
        route_note = ""
        route, route_why = credential_route(argv[1]) if stage == "vscan" else ("", "")
        if stage == "vscan" and ARGS.ssh_pass:
            # the route has to be one the tool can actually read, so the plan names
            # the route this run uses and why
            RUN["cred_route"] = {"route": route, "why": route_why}
            route_note = "credential route: %s (%s)" % (route, route_why)
        for dest, flag in FORWARD[stage]:
            val = getattr(ARGS, dest, None)
            if val in (None, "", [], False, 0):
                continue
            if stage == "vscan" and dest in SSH_CRED_DESTS:
                # a login is the gated action, so these flags go only with approval,
                # and only when the tool can actually authenticate here
                if not agg_ok("ssh_scan"):
                    skipped_ssh.append((flag, "the ssh_scan gate is not approved "
                                              "or not in scope"))
                    continue
                ok, why = login_dependency({"password": bool(ARGS.ssh_pass)})
                if not ok:
                    skipped_ssh.append((flag, why))
                    continue
                RUN["ssh_forwarded"] = True
                if dest == "ssh_pass" and route == "env":
                    continue
            if isinstance(val, bool):
                argv.append(flag)
            else:
                argv.extend([flag, str(val)])
        if stage == "netmap":
            argv.extend(["--output-dir", out])
        elif stage == "cfgscan":
            if not ARGS.hosts_file:
                argv.extend(["--hosts", os.path.join(out, "netmap-hosts.txt")])
            argv.extend(["--json-out", os.path.join(out, "cfgscan-report.json"),
                         "--report", os.path.join(out, "cfgscan-report.html")])
        if AGG["approved"] and stage in GATED_STAGES:
            # approval was collected here, so it is passed down as --auto-approve
            # instead of asking the same question again in each tool. The scope is
            # not widened: --aggressive is forwarded only when it was asked for.
            if ARGS.aggressive or AGG["only"]:
                argv.append("--aggressive")
            if AGG["only"]:
                argv.append("--aggressive-only")
                argv.append(",".join(AGG["only"]))
            argv.append("--auto-approve")
            AGG["passthrough"].append(
                {"stage": stage, "flag": "--auto-approve",
                 "note": "approval collected by orchestrate2026 and passed to the "
                         "tool as --auto-approve; scope %s"
                         % (", ".join(AGG["only"]) or
                            ("aggressive as requested" if ARGS.aggressive else
                             "not widened by this run"))})
        if stage == "vscan":
            # one run per target: this host, then each host that answered a
            # probe. The target list is not known until the netmap stage has
            # run, so the plan records the command template, not a guess.
            note = ("one run per target: this host, then each host that "
                    "answered a probe (--max-targets %d)" % ARGS.max_targets)
            if skipped_ssh:
                note += ", SSH credential flags not forwarded (%s)" % "; ".join(
                    "%s: %s" % (f, why) for f, why in skipped_ssh)
            if route_note:
                note += ", " + route_note
            plan.append({"stage": stage, "argv": argv, "per_target": True,
                         "note": note})
            continue
        plan.append({"stage": stage, "argv": argv})
    return plan

# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping — a fixed offline table, checked against the live
# ATT&CK matrix on 2026-12-11. Nothing is fetched at run time, and no
# technique id is invented: every id below is one that exists in the matrix,
# and the report says which findings have no mapping claimed.
#
# A mapping is an interpretation of what a condition would let an attacker do.
# It is not a claim that an attacker did it, and it is not a claim about a
# specific CVE. Findings whose own text does not name a stage or a category in
# the table are reported as unmapped rather than guessed.
# ---------------------------------------------------------------------------
ATTACK_VERIFIED_ON = "2026-12-11"
# Refresh cadence agreed with the user (2026-12-11): monthly. The table is never
# fetched at run time, so the run can only state how old the snapshot is — it
# cannot know whether an id changed. Past the cadence the report says the table is
# past its refresh interval, which is a statement about the table, not about the
# findings.
MITRE_REFRESH_DAYS = 31


def mitre_age_days():
    """Days between the table's verified-on date and this run, or None when the
    date cannot be read."""
    try:
        verified = time.strptime(ATTACK_VERIFIED_ON, "%Y-%m-%d")
    except ValueError:
        return None
    return max(0, int((time.time() - time.mktime(verified)) / 86400))

ATTACK = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1078.001": ("Valid Accounts: Default Accounts", "Initial Access"),
    "T1078.003": ("Valid Accounts: Local Accounts", "Initial Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Initial Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files",
                  "Credential Access"),
    "T1552.003": ("Unsecured Credentials: Shell History", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "Credential Access"),
    "T1212": ("Exploitation for Credential Access", "Credential Access"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1040": ("Network Sniffing", "Discovery"),
    "T1590.002": ("Gather Victim Network Information: DNS", "Reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid",
                  "Privilege Escalation"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                  "Privilege Escalation"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1611": ("Escape to Host", "Privilege Escalation"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1543.002": ("Create or Modify System Process: Systemd Service",
                  "Persistence"),
    "T1505.003": ("Server Software Component: Web Shell", "Persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares",
                  "Lateral Movement"),
    "T1071.003": ("Application Layer Protocol: Mail Protocols",
                  "Command and Control"),
    "T1005": ("Data from Local System", "Collection"),
    "T1602.001": ("Data from Configuration Repository: SNMP (MIB Dump)",
                  "Collection"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1048.003": ("Exfiltration Over Alternative Protocol: Exfiltration Over "
                  "Unencrypted Non-C2 Protocol", "Exfiltration"),
    "T1685.004": ("Disable or Modify Tools: Disable or Modify Linux Audit "
                  "System Log", "Defense Impairment"),
    "T1685.006": ("Disable or Modify Tools: Clear Linux or Mac System Logs",
                  "Defense Impairment"),
    "T1686.003": ("Disable or Modify System Firewall: Windows Host Firewall",
                  "Defense Impairment"),
    "T1600.001": ("Weaken Encryption: Reduce Key Space", "Defense Impairment"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1498.002": ("Network Denial of Service: Reflection Amplification",
                  "Impact"),
    "T1499.002": ("Endpoint Denial of Service: Service Exhaustion Flood",
                  "Impact"),
}

ATTACK_CAT = {
    "exposure": "T1190",
    "web": "T1190",
    "services": "T1046",
    "network": "T1046",
    "ot": "T1046",
    "credentials": "T1078.001",
    "accounts": "T1078.003",
    "secrets": "T1552.001",
    "privilege": "T1548",
    "containers": "T1611",
    "ssh": "T1021.004",
    "cleartext": "T1040",
    "amplification": "T1498.002",
    "crypto": "T1600.001",
    "tls": "T1600.001",
    "logging": "T1685.006",
    "snmp": "T1602.001",
}
ATTACK_GATE = {
    "dns-axfr": "T1590.002",
    "dns-recursion": "T1046",
    "snmp-community": "T1602.001",
    "udp-reflection": "T1498.002",
    "ftp-anon": "T1078.001",
    "smtp-relay": "T1071.003",
    "smb-null": "T1021.002",
    "credential-check": "T1110.001",
    "arp-sweep": "T1046",
    "ssh-brute": "T1110.001",
}
ATTACK_TERMS = {
    "zone transfer": "T1590.002",
    "setuid": "T1548.001",
    "setgid": "T1548.001",
    "sudo": "T1548.003",
    "authorized_keys": "T1098.004",
    "cron": "T1053.003",
    "crontab": "T1053.003",
    "systemd service": "T1543.002",
    "web shell": "T1505.003",
    "anonymous": "T1078.001",
    "default credential": "T1078.001",
    "default password": "T1078.001",
    "no password": "T1078.003",
    "audit": "T1685.004",
    "snmp": "T1602.001",
    "cleartext": "T1040",
    "plaintext": "T1040",
    "unencrypted": "T1048.003",
    "amplif": "T1498.002",
    "ransomware": "T1486",
    "encrypt": "T1486",
    "container escape": "T1611",
    "open relay": "T1071.003",
    "privilege escalation": "T1068",
    "remote code execution": "T1190",
}
ATTACK_NO_MAP = ["patching", "policy", "hardening", "meta", "eol_lifecycle"]

FOUR_STEP = ["Initial access", "Privilege escalation",
             "Persistence mechanism", "Payload operation"]
STAGE_CAT = {
    "exposure": "Initial access", "web": "Initial access",
    "services": "Initial access", "credentials": "Initial access",
    "accounts": "Initial access", "secrets": "Initial access",
    "ssh": "Initial access",
    "privilege": "Privilege escalation", "containers": "Privilege escalation",
    "cleartext": "Payload operation", "amplification": "Payload operation",
}
STAGE_TERMS = {
    "setuid": "Privilege escalation", "setgid": "Privilege escalation",
    "sudo": "Privilege escalation", "privilege escalation":
        "Privilege escalation", "container escape": "Privilege escalation",
    "escape to host": "Privilege escalation",
    "authorized_keys": "Persistence mechanism", "cron":
        "Persistence mechanism", "crontab": "Persistence mechanism",
    "systemd service": "Persistence mechanism", "web shell":
        "Persistence mechanism",
    "create account": "Persistence mechanism",
    "anonymous": "Initial access", "default credential": "Initial access",
    "default password": "Initial access",
    "remote code execution": "Initial access",
    "cleartext": "Payload operation", "unencrypted": "Payload operation",
    "amplif": "Payload operation", "ransomware": "Payload operation",
    "encrypt": "Payload operation",
}


def map_attack(f):
    """Technique rows for one finding. Category/gate lookups are the tool's
    own category, term lookups require the term to appear in the finding's own
    text, so nothing is claimed that the finding does not support."""
    text = " ".join([f["title"], f["detail"]] + f["evidence"]).lower()
    rows, seen = [], set()
    for basis, key in (("gate", f["ref"]), ("category", f["category"])):
        tid = ATTACK_GATE.get(key) if basis == "gate" else ATTACK_CAT.get(key)
        if tid and tid not in seen:
            seen.add(tid)
            rows.append({"id": tid, "name": ATTACK[tid][0],
                         "tactic": ATTACK[tid][1], "basis": basis})
    for term, tid in ATTACK_TERMS.items():
        if term in text and tid not in seen:
            seen.add(tid)
            rows.append({"id": tid, "name": ATTACK[tid][0],
                         "tactic": ATTACK[tid][1],
                         "basis": "term:%s" % term})
    return rows


def assign_stage(f):
    """One stage per finding: the term in the finding's own text wins, then
    the tool's category. A finding that names neither is left unassigned."""
    text = " ".join([f["title"], f["detail"]] + f["evidence"]).lower()
    for term, stage in STAGE_TERMS.items():
        if term in text:
            return stage, "term:%s" % term
    stage = STAGE_CAT.get(f["category"])
    if stage:
        return stage, "category:%s" % f["category"]
    return "", "no stage named by the finding's own text or category"


# ---------------------------------------------------------------------------
# Normalizer. Each tool is read with its own field names, because that is the
# interface each one publishes. Nothing is re-scored: severity is only
# brought to one spelling.
# ---------------------------------------------------------------------------
def as_list(value):
    if isinstance(value, list):
        return [str(v) for v in value]
    if value in (None, ""):
        return []
    return [str(value)]


def norm_netmap(doc):
    out = []
    for f in doc.get("findings") or []:
        out.append({"tool": "netmap2026", "host": f.get("host") or "network",
                    "severity": sev_norm(f.get("severity")),
                    "category": f.get("category") or "",
                    "ref": f.get("agg_id") or "",
                    "title": f.get("title") or "",
                    "detail": f.get("detail") or "",
                    "evidence": as_list(f.get("evidence")),
                    "fix": f.get("fix") or ""})
    return out


def norm_cfgscan(doc):
    out = []
    for f in doc.get("findings") or []:
        out.append({"tool": "cfgscan2026", "host": f.get("host") or "local",
                    "severity": sev_norm(f.get("sev")),
                    "category": f.get("cat") or "",
                    "ref": f.get("agg_id") or "",
                    "title": f.get("title") or "",
                    "detail": f.get("detail") or "",
                    "evidence": as_list(f.get("evidence")),
                    "fix": f.get("fix") or ""})
    return out


def norm_vscan(doc):
    out = []
    for f in doc.get("findings") or []:
        product = (f.get("product") or "") + (
            " " + f["version"] if f.get("version") else "")
        # The observation column carries what a plugin actually read, in the plugin's own
        # words. The orchestrator does not turn an observation into a verdict: a plugin
        # that could not decide is shown as could not decide.
        obs = "; ".join("%s: %s" % (p.get("id"), p.get("verdict"))
                        for p in (f.get("plugins") or [])[:3])
        out.append({"tool": "vscan2026", "host": f.get("host") or "",
                    "severity": sev_norm(f.get("severity")),
                    "category": "cve",
                    "ref": f.get("cve") or "",
                    "title": " ".join([x for x in [f.get("cve"), product]
                                       if x]),
                    "detail": f.get("desc") or f.get("match_reason") or "",
                    "evidence": as_list(f.get("evidence")),
                    "fix": f.get("fix_target") or "",
                    "cvss": f.get("score"), "confidence": f.get("confidence"),
                    "membership": f.get("membership"),
                    "observation": obs,
                    "kev": bool(f.get("kev"))})
    return out

# ---------------------------------------------------------------------------
# Running the tools. The orchestrator sends no packets itself: it starts each
# sibling script and reads what it prints, line by line, as it arrives.
# ---------------------------------------------------------------------------
STOP = threading.Event()
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


LOGIN_LINE_RE = re.compile(r"SSH auth failed|Permission denied \(|login succeeded|"
                           r"SSH authenticated scan on|logging in to", re.I)
LOGIN_SIDE_EFFECT = ("the login path also writes the target's host key to "
                     "~/.ssh/known_hosts on first contact, which is a change "
                     "outside this tool's output directory")


def child_line(stage, line):
    # the tools' output is read as text here, so colour codes are stripped
    line = ANSI.sub("", line.rstrip())
    if not line:
        return
    kind = "child"
    if re.match(r"^\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)\b", line, re.I):
        kind = "finding"
    elif line.startswith("[!]"):
        kind = "warn"
    if stage == "vscan" and LOGIN_LINE_RE.search(line):
        # the login outcome is the tool's own record; this only copies what it said
        RUN.setdefault("login_lines", []).append(line)
    emit(stage, kind, line)


def signal_group(proc, sig):
    """Signal the whole process group. Each sibling is a bash wrapper that starts
    a python process, so a signal sent only to the wrapper can leave the tool
    running; the group is what has to be signalled."""
    try:
        os.killpg(os.getpgid(proc.pid), sig)
        return True
    except OSError:
        return False


def stop_child(proc, reader, label):
    """Stop the tool and record what actually happened, not what was intended.
    Each sibling is a bash wrapper that starts a python process: the wrapper can
    exit on the signal while the tool itself keeps running, so the whole process
    group is signalled and the reader is watched — if something in the group is
    still writing after the grace period, it is killed instead of being allowed
    to finish."""
    signal_group(proc, signal.SIGTERM) or proc.terminate()
    end = time.time() + 5
    while time.time() < end and reader.is_alive():
        reader.join(0.2)
    killed = False
    if reader.is_alive():
        killed = True
        add_limit("%s did not honour the stop signal, so the process group was "
                  "killed." % label)
        signal_group(proc, signal.SIGKILL) or proc.kill()
        reader.join(3)
    return proc.wait(), killed


def run_one(stage, argv, label, env=None):
    """Run one tool invocation, stream its output, and return
    (exit code, seconds, stop_reason, killed). stop_reason is None, 'q', or
    'timeout'. The tools write their report at the end of a run, so a stopped
    tool usually writes nothing, and the caller records that instead of guessing."""
    started = time.time()
    emit(stage, "stage", "%s %s%s" % (
        label, " ".join(argv),
        " [credential through the environment, not on the command line]"
        if env and env.get("VSCAN_SSH_PASS") else ""))
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                bufsize=1, start_new_session=True, env=env)
    except OSError as e:
        add_limit("%s could not be started: %s" % (label, e))
        return 2, 0.0, None, False
    t = threading.Thread(target=lambda: [child_line(stage, ln)
                                         for ln in proc.stdout],
                          daemon=True)
    t.start()
    reason = None
    while t.is_alive():
        if STOP.is_set():
            reason = "q"
            break
        t.join(0.2)
        if time.time() - started > ARGS.stage_timeout:
            reason = "timeout"
            break
    if reason is None:
        return proc.wait(), time.time() - started, None, False
    rc, killed = stop_child(proc, t, label)
    if reason == "q":
        add_limit("%s was stopped with q at %ss." % (label, round(time.time() - started, 1)))
    else:
        add_limit("%s was stopped by --stage-timeout (%ss) at %ss."
                  % (label, ARGS.stage_timeout, round(time.time() - started, 1)))
    return rc, time.time() - started, reason, killed


def parse_hosts_file(path):
    """Hosts file read with cfgscan2026.sh's own documented rule: '#' starts a
    comment, and host and ports are split on ':' or ','."""
    out = []
    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError as e:
        add_limit("hosts file %s could not be read: %s" % (path, e))
        return out
    for line in raw.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        parts = re.split(r"[,:]\s*", line)
        host = parts[0].strip()
        ports = [int(x) for x in parts[1:] if x.strip().isdigit()]
        if host:
            out.append({"host": host, "ports": ports})
    return out


def read_json(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        add_limit("%s could not be read as JSON: %s" % (path, e))
        return None


def stopped_wrote_nothing(label, path, reason):
    """Each tool writes its report at the end of a run, so stopping one normally
    means it has written nothing. The report has to say that instead of counting
    an empty stage as 'nothing was found'."""
    if reason is None or os.path.exists(path):
        return False
    add_limit("%s was stopped before it wrote %s; each tool writes its report at "
              "the end of a run, so this combined report contains no findings "
              "from that run." % (label, os.path.basename(path)))
    return True


def vscan_targets(docs):
    """Targets for vscan2026.sh: this host first, then each host netmap2026.sh
    recorded as having answered a probe (or the hosts given by --hosts-file).
    "local" means this host and is scanned first."""
    targets = [{"host": "local", "why": "this host", "services": []}]
    doc = docs.get("netmap")
    if doc:
        hosts = doc.get("hosts") or {}
        for ip, h in sorted(hosts.items()):
            if h.get("services"):
                targets.append({"host": ip, "why": "answered a probe",
                                "services": [s.get("port") for s
                                             in h.get("services") or []]})
    if len(targets) == 1:
        for entry in parse_hosts_file(ARGS.hosts_file or ""):
            targets.append({"host": entry["host"],
                            "why": "listed in --hosts-file",
                            "services": entry["ports"]})
    return targets


LOCAL_NAMES = ("127.0.0.1", "localhost", "::1", "[::1]")


def is_this_machine(host):
    """A target that is the same physical system as the "local" target, so its
    findings are the same machine counted a second time."""
    return host in LOCAL_NAMES


def verified_credentials(doc):
    """cfgscan2026.sh writes successes_list as 'host:port user/pw (type)'.
    Only an ssh-type success can be used by vscan2026.sh, which authenticates
    over SSH. Others are reported, not used."""
    out, unused = [], []
    for line in (doc or {}).get("cred", {}).get("successes_list") or []:
        m = re.match(r"^(\S+?):(\d+)\s+(\S+?)/(.+?)\s+\((\w+)\)$", str(line))
        if not m:
            unused.append(str(line))
            continue
        entry = {"host": m.group(1), "port": int(m.group(2)),
                 "user": m.group(3), "password": m.group(4),
                 "type": m.group(5), "source": str(line)}
        (out if entry["type"] == "ssh" else unused).append(entry)
    return out, unused


def login_dependency(cred):
    """What vscan2026.sh needs in order to log in with this credential: ssh for
    any connection, sshpass for a password. Returns (can_login, reason), so an
    approved gate that cannot be executed here is reported as not executed."""
    if not shutil.which("ssh"):
        return False, "ssh is not installed, so vscan2026.sh cannot connect"
    if cred.get("password") and not shutil.which("sshpass"):
        return False, "password auth needs sshpass, which is not installed"
    return True, "ssh and sshpass are both present"


def login_tools():
    """Which login tool vscan2026.sh would use for an authenticated scan, and
    whether it is available here. Reported so the gate audit names the tool."""
    ok, why = login_dependency({"password": True})
    return {"tool": "vscan2026.sh", "ssh": bool(shutil.which("ssh")),
            "sshpass": bool(shutil.which("sshpass")),
            "usable_for_password_auth": ok, "note": why}


def tool_doc_name(doc):
    """Each tool names itself in its own document: vscan2026 at the top level,
    netmap and cfgscan inside meta."""
    return (doc.get("tool") or (doc.get("meta") or {}).get("tool") or "")


def pipeline():
    stages = RUN["stages_list"]
    out = ARGS.output_dir
    os.makedirs(out, exist_ok=True)
    docs = {}
    emit("gate", "gate", "requested=%s approved=%s scope=%s"
         % ("yes" if AGG["requested"] else "no",
            "yes" if AGG["approved"] else ("declined" if AGG["declined"]
                                           else "no"),
            ", ".join(AGG["only"]) or "all"))
    plan = build_plan()
    for entry in plan:
        emit("plan", "plan", " ".join(entry["argv"])
             + (" " + entry["note"] if entry.get("note") else ""))
    if ARGS.dry_run:
        emit("plan", "info", "--dry-run: nothing was executed and nothing "
             "was written.")
        RUN["exit_code"] = 0
        return 0

    for stage in stages:
        if stage == "report":
            continue
        if STOP.is_set():
            add_limit("the run was stopped with q: stage %s and anything after "
                      "it did not run." % stage)
            break
        entry = next((p for p in plan if p["stage"] == stage), None)
        if entry is None:
            continue
        argv = entry["argv"]
        if not os.path.exists(argv[1]):
            add_limit("refused: %s is not in --tools-dir" % argv[1])
            RUN["exit_code"] = 2
            return 2
        if stage == "vscan":
            targets = vscan_targets(docs)
            if len(targets) == 1:
                add_limit("no remote target: the netmap stage produced no "
                          "report in %s and %s, so only this host was scanned."
                          % (out, ("--hosts-file %s listed no hosts"
                                   % ARGS.hosts_file) if ARGS.hosts_file
                              else "no --hosts-file was given"))
            used = targets[:ARGS.max_targets]
            if len(targets) > len(used):
                add_limit("--max-targets %d capped the list: %d of %d targets "
                          "were scanned." % (ARGS.max_targets, len(used),
                                             len(targets)))
            creds, unused = verified_credentials(docs.get("cfgscan"))
            by_host = {c["host"]: c for c in creds}
            for c in unused:
                add_limit("verified credential %s is %s, not ssh; "
                          "vscan2026.sh cannot scan it authenticated."
                          % (c["source"], c["type"]))
                RUN["cred_handoff"].append({"source": c["source"], "host": None,
                                            "used": False,
                                            "reason": "channel type is %s, and "
                                                      "vscan2026.sh authenticates "
                                                      "over SSH only" % c["type"]})
            # an approved gate still needs the tool to be able to log in
            if RUN.get("ssh_flags"):
                if not agg_ok("ssh_scan"):
                    add_limit("the SSH credential flags were not forwarded: the "
                              "ssh_scan gate was not approved, so no target is "
                              "logged in to.")
                else:
                    ok, why = login_dependency({"password": ARGS.ssh_pass})
                    if not ok:
                        add_limit("the SSH credential flags cannot be used: %s." % why)
            route, route_why = credential_route(argv[1])
            RUN["cred_route"] = {"route": route, "why": route_why}
            used_auth, runs, totals = [], [], {}
            ssh_n = 0
            for tgt in used:
                if STOP.is_set():
                    add_limit("stopped with q: the remaining targets were not "
                              "scanned.")
                    break
                one = list(argv)
                run_env = dict(os.environ)
                label = tgt["host"]
                if is_this_machine(tgt["host"]):
                    add_limit("%s is this machine, so the combined totals count "
                              "the same system twice: the local scan and a "
                              "network scan of loopback." % tgt["host"])
                cred = by_host.get(tgt["host"])
                auth = None
                hand = None
                if RUN.get("ssh_forwarded"):
                    auth = "flags given to orchestrate2026 (%s)" % ", ".join(
                        d.replace("_", "-") for d in RUN["ssh_flags"])
                    if route == "env" and ARGS.ssh_pass:
                        run_env["VSCAN_SSH_PASS"] = ARGS.ssh_pass
                    hand = {"source": auth, "host": tgt["host"], "used": True,
                            "reason": "gate approved, flags forwarded; password via "
                                      "%s" % ("the environment" if route == "env"
                                             else "the command line"),
                            "outcome": None}
                    RUN["cred_handoff"].append(hand)
                    ssh_n += 1
                    mark_ran("ssh_scan")
                if cred:
                    if not agg_ok("auth-scan"):
                        add_limit("verified credential %s was not used: the gate "
                                  "was not approved. %s is scanned "
                                  "unauthenticated." % (cred["source"],
                                                        tgt["host"]))
                        hand = {"source": cred["source"], "host": tgt["host"],
                                "used": False, "reason": "gate not approved",
                                "outcome": None}
                        RUN["cred_handoff"].append(hand)
                    else:
                        ok, why = login_dependency(cred)
                        if not ok:
                            add_limit("verified credential %s could not be used for "
                                      "%s: %s. %s is scanned unauthenticated."
                                      % (cred["source"], tgt["host"], why,
                                         tgt["host"]))
                            hand = {"source": cred["source"], "host": tgt["host"],
                                    "used": False, "reason": why, "outcome": None}
                            RUN["cred_handoff"].append(hand)
                        else:
                            one.extend(["--ssh-user", cred["user"],
                                        "--ssh-port", str(cred["port"])])
                            if route == "env":
                                run_env["VSCAN_SSH_PASS"] = cred["password"]
                                where = "the environment (%s)" % route_why
                            else:
                                one.extend(["--ssh-pass", cred["password"]])
                                where = "the command line, visible in the process list"
                            mark_ran("auth-scan")
                            auth = cred["source"]
                            used_auth.append(auth)
                            hand = {"source": cred["source"], "host": tgt["host"],
                                    "used": True,
                                    "reason": "gate approved and the login tools are "
                                              "present (%s); credential via %s"
                                              % (why, where),
                                    "outcome": None}
                            RUN["cred_handoff"].append(hand)
                            label = "%s invoked with credential %s " \
                                    "(gated id auth-scan)" % (
                                tgt["host"], cred["user"])
                            add_limit("the credential was passed on %s.%s"
                                      % (where, "" if route == "env" else
                                         " --ssh-key is the safer route."))
                if tgt["host"] != "local":
                    one.append(tgt["host"])
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", tgt["host"])
                json_path = os.path.join(out, "vscan-%s.json" % safe)
                one.extend(["--json-out", json_path,
                            "--report", os.path.join(out, "vscan-%s.html" % safe)])
                before = len(RUN.get("login_lines") or [])
                rc, secs, stopped, killed = run_one(
                    stage, one, label,
                    run_env if run_env.get("VSCAN_SSH_PASS") else None)
                wrote = os.path.exists(json_path)
                own = (RUN.get("login_lines") or [])[before:]
                # the login outcome is the tool's own record; this copies what it said
                if auth and tgt["host"] == "local":
                    outcome = "no login: the target is this host, so vscan2026.sh " \
                              "used the local inventory"
                elif own:
                    outcome = own[-1]
                elif auth:
                    outcome = "the tool printed no login line, so the outcome is " \
                              "not known here"
                else:
                    outcome = None
                if hand:
                    hand["outcome"] = outcome
                if stopped and not wrote:
                    stopped_wrote_nothing(label, json_path, stopped)
                d = read_json(json_path) if wrote else None
                if d:
                    docs.setdefault("vscan", []).append(d)
                    r_counts = d.get("counts") or {}
                    for k, v in r_counts.items():
                        totals[k] = totals.get(k, 0) + v
                    RUN["tool_versions"][tool_doc_name(d) or "vscan2026"] = \
                        find_version(d)
                runs.append({"target": tgt["host"], "exit": rc,
                             "seconds": round(secs, 1),
                             "stopped": stopped, "killed": killed,
                             "wrote_report": wrote,
                             "cred_used": bool(auth),
                             "cred_source": auth,
                             "credential_route": route if auth else None,
                             "credential_in_process_list": bool(
                                 "--ssh-pass" in one),
                             "login_attempted": bool(auth) and tgt["host"] != "local",
                             "login_outcome": outcome,
                             "json": json_path,
                             "counts": (d or {}).get("counts") or {}})
            if any(r.get("login_attempted") for r in runs):
                add_limit(LOGIN_SIDE_EFFECT)
            if ssh_n:
                mark_ran("ssh_scan", "flags forwarded for %d target(s)" % ssh_n)
            if used_auth:
                mark_ran("auth-scan", "credential forwarded for %d target(s)"
                         % len(used_auth))
                emit(stage, "info", "runs invoked with a credential: %s "
                     "(whether the login succeeded is vscan2026.sh's own record)"
                     % ", ".join(used_auth))
            RUN["stages"].append({"stage": stage, "command": " ".join(argv),
                                  "status": "%d targets run" % len(runs),
                                  "exit": max([r["exit"] for r in runs] or [0]),
                                  "seconds": round(sum(r["seconds"] for r in runs),
                                                   1),
                                  "counts": totals, "runs": runs})
            continue

        rc, secs, stopped, killed = run_one(stage, argv, stage)
        if stage == "netmap":
            json_path = os.path.join(out, "netmap-report.json")
            files = [os.path.join(out, n) for n in
                     ("netmap-report.json", "netmap-report.html",
                      "netmap-services.csv", "netmap-hosts.txt",
                      "netmap-pressure.json")]
        else:
            json_path = argv[argv.index("--json-out") + 1]
            files = [json_path, argv[argv.index("--report") + 1]]
        if stopped:
            stopped_wrote_nothing(stage, json_path, stopped)
        doc = read_json(json_path) if os.path.exists(json_path) else None
        docs[stage] = doc
        counts = ((doc or {}).get("meta") or {}).get("counts") or \
            (doc or {}).get("counts") or {}
        RUN["stages"].append({"stage": stage, "command": " ".join(argv),
                              "status": "stopped" if stopped else "ran",
                              "stop_reason": stopped, "killed": killed,
                              "wrote_report": bool(doc),
                              "exit": rc, "seconds": round(secs, 1),
                              "counts": counts,
                              "files": [f for f in files if os.path.exists(f)]})
        if doc:
            RUN["tool_versions"][tool_doc_name(doc) or stage] = find_version(doc)

    # stages skipped but whose output already exists are read as input
    for stage in STAGES_ALL:
        if stage in stages or stage == "report":
            continue
        if stage == "vscan":
            prior = [os.path.join(out, n) for n in sorted(os.listdir(out))
                     if n.startswith("vscan-") and n.endswith(".json")] \
                if os.path.isdir(out) else []
            docs[stage] = [d for d in (read_json(p) for p in prior) if d]
            if docs[stage]:
                emit(stage, "info", "skipped, read from a prior run (%d files)"
                     % len(prior))
                RUN["stages"].append(
                    {"stage": stage, "command": "",
                     "status": "read from a prior run (%d files)" % len(prior),
                     "exit": None, "seconds": 0.0, "counts": {},
                     "files": prior})
                RUN["tool_versions"][tool_doc_name(docs[stage][0]) or "vscan2026"] = \
                    find_version(docs[stage][0])
            continue
        path = {"netmap": os.path.join(out, "netmap-report.json"),
                "cfgscan": os.path.join(out, "cfgscan-report.json")}.get(stage)
        doc = read_json(path) if path else None
        if doc:
            docs[stage] = doc
            emit(stage, "info", "skipped, read from a prior run (%s)" % path)
            RUN["stages"].append({"stage": stage, "command": "",
                                  "status": "read from a prior run (%s)" % path,
                                  "exit": None, "seconds": 0.0,
                                  "counts": (doc.get("meta") or {}).get(
                                      "counts") or doc.get("counts") or {}})
            RUN["tool_versions"][tool_doc_name(doc) or stage] = find_version(doc)
    RUN["docs"] = docs
    return aggregate()

# ---------------------------------------------------------------------------
# Aggregate: one combined view of the three tools' own outputs.
# ---------------------------------------------------------------------------
def aggregate():
    docs = RUN.get("docs") or {}
    findings = []
    for stage, fn in (("netmap", norm_netmap), ("cfgscan", norm_cfgscan),
                      ("vscan", norm_vscan)):
        doc = docs.get(stage)
        if doc is None:
            continue
        items = doc if isinstance(doc, list) else [doc]
        for d in items:
            if d:
                findings.extend(fn(d))
    for f in findings:
        f["attack"] = map_attack(f)
        f["stage"], f["stage_basis"] = assign_stage(f)
    RUN["findings"] = findings

    counts = {s: 0 for s in SEV_ORDER}
    by_tool = {}
    for f in findings:
        counts[f["severity"]] += 1
        t = by_tool.setdefault(f["tool"], {s: 0 for s in SEV_ORDER})
        t[f["severity"]] += 1
    RUN["combined_counts"] = counts
    RUN["by_tool"] = by_tool

    # Each tool's own honesty statements travel into the combined report verbatim:
    # the combined view cannot claim more than the tool that produced the finding.
    # The loop reads the docs as they were consumed, including a stage that was
    # skipped and whose output was read from a prior run.
    for stage, doc in docs.items():
        items = doc if isinstance(doc, list) else [doc]
        for d in items:
            if not d:
                continue
            for key in ("membership_line", "cache_line", "plugin_line"):
                line = d.get(key) or (d.get("meta") or {}).get(key)
                if line:
                    add_limit("%s: %s" % (d.get("tool") or stage, line))

    four = {s: [] for s in FOUR_STEP}
    unassigned = []
    for f in findings:
        if f["stage"]:
            four[f["stage"]].append(f)
        else:
            unassigned.append(f)
    RUN["four_step"] = four
    RUN["unassigned"] = unassigned

    rows = []
    for f in findings:
        for a in f["attack"]:
            rows.append({"tool": f["tool"], "host": f["host"],
                         "severity": f["severity"], "ref": f["ref"],
                         "title": f["title"], "id": a["id"],
                         "name": a["name"], "tactic": a["tactic"],
                         "basis": a["basis"]})
    RUN["attack_rows"] = rows

    rem = {"groups": [], "actions": [], "first": []}
    for stage in RUN["stages_list"]:
        doc = docs.get(stage)
        items = doc if isinstance(doc, list) else [doc]
        for d in items:
            if not d:
                continue
            for g in d.get("mitigation_plan") or []:
                rem["groups"].append({"tool": d.get("tool") or stage,
                                      "action": g.get("action"),
                                      "kind": g.get("kind"),
                                      "resolves": g.get("resolves"),
                                      "p0": g.get("p0"), "p1": g.get("p1"),
                                      "hosts": g.get("hosts") or []})
            for r in d.get("rank") or []:
                rem["actions"].append({"tool": d.get("tool") or stage,
                                       "host": r.get("host"),
                                       "severity": sev_norm(r.get("severity")),
                                       "action": r.get("fix") or "",
                                       "title": r.get("title") or ""})
    for f in findings:
        if f["fix"] and f["tool"] == "cfgscan2026":
            rem["actions"].append({"tool": f["tool"], "host": f["host"],
                                   "severity": f["severity"],
                                   "action": f["fix"], "title": f["title"]})
    rem["first"] = sorted(findings, key=lambda f: (SEV_RANK[f["severity"]],
                                                    f["tool"], f["host"]))[:15]
    RUN["remediation"] = rem

    # every tool that recorded a host contributes a row, not only netmap: a run
    # that skipped the netmap stage still has hosts, and each row says which tool
    # saw it.
    hosts = []
    rec = {}

    def host_row(ip, source):
        if ip not in rec:
            rec[ip] = {"host": ip, "mac": None, "vendor": None, "class": None,
                       "name": None, "services": [], "sources": [],
                       "findings": 0, "same_as_local": is_this_machine(ip)}
        if source not in rec[ip]["sources"]:
            rec[ip]["sources"].append(source)
        return rec[ip]

    doc = docs.get("netmap")
    if isinstance(doc, dict):
        for ip, h in sorted((doc.get("hosts") or {}).items()):
            r = host_row(ip, "netmap2026")
            r["mac"] = h.get("mac")
            r["vendor"] = (h.get("oui") or {}).get("vendor")
            r["class"] = (h.get("classification") or {}).get("label")
            r["name"] = h.get("name")
            r["services"] = [s.get("port") for s in h.get("services") or []
                             if s.get("port")]

    cdoc = docs.get("cfgscan")
    if isinstance(cdoc, dict):
        # cfgscan2026.sh writes the host list under meta; the plain top-level form
        # is accepted too so a changed shape does not silently drop rows.
        for ip in (cdoc.get("hosts") or (cdoc.get("meta") or {}).get("hosts")
                   or []):
            if isinstance(ip, dict):
                ip = ip.get("host")
            if ip:
                host_row(ip, "cfgscan2026")

    for stage in RUN["stages"]:
        if stage["stage"] == "vscan":
            for r in stage.get("runs") or []:
                host_row(r["target"], "vscan2026")

    for ip in sorted(rec):
        rec[ip]["findings"] = sum(1 for f in findings if f["host"] == ip)
        hosts.append(rec[ip])
    RUN["hosts"] = hosts
    RUN["cred"] = (docs.get("cfgscan") or {}).get("cred") or {}
    return build_report()


def build_report():
    out = ARGS.output_dir
    paths = {"html": ARGS.report or os.path.join(out, "assess-report.html"),
             "json": ARGS.json_out or os.path.join(out, "assess-report.json"),
             "csv": ARGS.csv_out or os.path.join(out, "assess-findings.csv"),
             "log": ARGS.log or os.path.join(
                 out, "assess-run-%s.log" % RUN["run_id"])}
    RUN["paths"] = paths
    counts = RUN["combined_counts"]
    RUN["exit_code"] = 1 if counts.get("critical") or counts.get("high") else 0
    # a tool that refused something (its own exit 2) is an error for this run too
    if any(s.get("exit") == 2 for s in RUN["stages"]):
        RUN["exit_code"] = 2

    # one log file per run, named with the run id, so one run's evidence is not
    # mixed with another's
    if os.path.exists(paths["log"]):
        add_limit("the run log %s already exists, so this run's lines were appended "
                  "to it instead of replacing it (two runs started in the same second, "
                  "or --log names a file that was used before)." % paths["log"])
        log_mode = "a"
    else:
        log_mode = "w"

    age = mitre_age_days()
    if age is not None and age > MITRE_REFRESH_DAYS:
        add_limit("the MITRE table is %d days old, past the %d-day refresh "
                  "interval it was checked on %s, so technique ids and names may "
                  "be stale. The table is not fetched at run time, so this run "
                  "can only state its age; it cannot know whether an id changed."
                  % (age, MITRE_REFRESH_DAYS, ATTACK_VERIFIED_ON))

    doc = {
        "tool": APP_NAME, "version": APP_VER,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "seconds": round(time.time() - RUN["started"], 1),
        "stages": RUN["stages"], "gate": AGG,
        "counts": counts, "counts_by_tool": RUN["by_tool"],
        "four_step": {s: [{"id": f_id(f), "basis": f["stage_basis"],
                           "tool": f["tool"], "host": f["host"],
                           "severity": f["severity"], "title": f["title"]}
                          for f in RUN["four_step"][s]] for s in FOUR_STEP},
        "unassigned": [f_id(f) for f in RUN["unassigned"]],
        "attack": {"verified_on": ATTACK_VERIFIED_ON,
                   "refresh_days": MITRE_REFRESH_DAYS,
                   "age_days": mitre_age_days(),
                   "past_refresh_interval": (mitre_age_days() is not None and
                                             mitre_age_days() > MITRE_REFRESH_DAYS),
                   "rows": RUN["attack_rows"]},
        "remediation": RUN["remediation"], "hosts": RUN["hosts"],
        "cred": RUN.get("cred") or {},
        "cred_handoff": RUN.get("cred_handoff") or [],
        "credential_route": RUN.get("cred_route") or {},
        "login_tools": login_tools(),
        "findings": RUN["findings"], "limitations": RUN["limitations"],
        "tool_versions": RUN["tool_versions"], "log": RUN["events"],
        "run_id": RUN["run_id"],
        "paths": paths, "exit_code": RUN["exit_code"],
    }
    with open(paths["json"], "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(build_html(doc))
    with open(paths["csv"], "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["tool", "host", "severity", "category", "ref", "title",
                    "detail", "fix", "membership", "observation", "stage",
                    "stage_basis", "attack_ids"])
        for f in RUN["findings"]:
            w.writerow([f["tool"], f["host"], f["severity"], f["category"],
                        f["ref"], f["title"], re.sub(r"\s+", " ",
                                                     str(f["detail"]))[:180],
                        f["fix"], f.get("membership") or "",
                        f.get("observation") or "", f["stage"] or "",
                        f["stage_basis"], ", ".join(a["id"] for a in f["attack"])])
    with open(paths["log"], log_mode, encoding="utf-8") as fh:
        for ev in RUN["events"]:
            fh.write("[%s] %s %s %s\n" % (ev["t"], ev["stage"] or "run",
                                          ev["kind"], ev["text"]))
    RUN["paths"] = paths
    return RUN["exit_code"]


def f_id(f):
    return "%s|%s|%s" % (f["tool"], f["host"], f["ref"] or f["title"][:60])


CSS = """
body{font-family:system-ui,Segoe UI,sans-serif;margin:1.2rem;color:#16181d}
h1{font-size:1.35rem;margin:.2rem 0 .6rem}h2{font-size:1.1rem;margin:1.2rem 0
.4rem}h3{font-size:1rem;margin:.8rem 0 .3rem}table{border-collapse:collapse;
width:100%;font-size:.9rem}th,td{border:1px solid #d8dbe0;padding:.35rem
.5rem;text-align:left;vertical-align:top}th{background:#f2f4f7}
.pill{display:inline-block;padding:.15rem .5rem;border-radius:6px;margin:0
.25rem;font-size:.85rem}.critical{background:#7b1f1f;color:#fff}
.high{background:#b23b3b;color:#fff}.medium{background:#c9822f;color:#fff}
.low{background:#4c7d4c;color:#fff}.info{background:#e6e9ef;color:#16181d}
.note{background:#f7f4e8;border:1px solid #e3dcc7;padding:.6rem .8rem;
margin:.6rem 0;font-size:.9rem}.stage{border:1px solid #d8dbe0;padding:.6rem;
margin:.4rem 0;border-radius:6px}.stage h3{margin-top:0}code{font-size:.85rem}
.muted{color:#5c6470}
"""


def esc(text):
    return HP.escape(str(text))


def pill(sev, n):
    return '<span class="pill %s">%s %d</span>' % (sev, sev.upper(), n)


def pill_only(sev):
    return '<span class="pill %s">%s</span>' % (sev, sev.upper())


def build_html(doc):
    p = []
    p.append("<!doctype html><html><head><meta charset='utf-8'>"
             "<title>orchestrate2026 assessment</title><style>%s</style>"
             "</head><body>" % CSS)
    p.append("<h1>One-stop assessment — orchestrate2026 v%s</h1>" % APP_VER)
    p.append("<p class='muted'>generated %s | %s s wall time | exit code %d "
             "(0 = no HIGH/CRITICAL, 1 = HIGH/CRITICAL present, 2 = error or "
             "refused input)</p>" % (esc(doc["generated"]), doc["seconds"],
                                     doc["exit_code"]))
    p.append("<p class='note'>This report combines the outputs of the tools "
             "listed below. Findings, counts, remediations and limitations "
             "come from each tool's own output and are read with that tool's "
             "own field names. Nothing here was re-scored, renamed or "
             "inferred.</p>")

    # stages
    p.append("<h2>What ran</h2>")
    p.append("<p class='muted'>Counts are each tool's own counts field. "
             "vscan2026 writes priority buckets, so its counts are shown as it "
             "wrote them, not converted to severities.</p>")
    p.append("<table><tr><th>Stage</th><th>Command</th>"
             "<th>Status</th><th>Exit</th><th>Seconds</th><th>Counts</th>"
             "</tr>")
    for s in RUN["stages"]:
        cnt = " ".join(pill(k, v) for k, v in
                       sorted((s.get("counts") or {}).items(),
                              key=lambda kv: SEV_RANK.get(kv[0], 9)))
        status = s["status"]
        if s.get("stop_reason"):
            status += " (%s)" % s["stop_reason"]
            if not s.get("wrote_report"):
                status += ", wrote no report"
        p.append("<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s"
                 "</td><td>%s</td><td>%s</td></tr>"
                 % (esc(s["stage"]), esc(s["command"]), esc(status),
                    esc("" if s["exit"] is None else s["exit"]),
                    esc(s["seconds"]), cnt or "—"))
    p.append("</table>")

    runs = [r for s in RUN["stages"] if s["stage"] == "vscan"
            for r in (s.get("runs") or [])]
    if runs:
        p.append("<table><tr><th>Target</th><th>Credential</th>"
                 "<th>Login attempted</th>"
                 "<th>Login outcome (the tool's own record)</th>"
                 "<th>Wrote report</th></tr>")
        for r in runs:
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (esc(r["target"]), esc(r.get("cred_source") or "none"),
                        esc("yes" if r.get("login_attempted") else "no"),
                        esc(r.get("login_outcome") or "no credential, so no login"),
                        esc("yes" if r.get("wrote_report") else "no")))
        p.append("</table>")

    # combined summary
    p.append("<h2>Combined findings</h2><p>")
    p.append(" ".join(pill(s, doc["counts"][s]) for s in SEV_ORDER))
    p.append("</p><table><tr><th>Tool</th>%s</tr>"
             % "".join("<th>%s</th>" % s.upper() for s in SEV_ORDER))
    for tool, c in sorted(RUN["by_tool"].items()):
        p.append("<tr><td>%s</td>%s</tr>" % (esc(tool), "".join(
            "<td>%d</td>" % c[s] for s in SEV_ORDER)))
    p.append("</table>")

    # four-step breakdown
    p.append("<h2>Four-step breakdown of the findings</h2>")
    p.append("<p class='note'>A finding is placed in a step only when its own "
             "text or its tool's own category names that step. Findings that "
             "name no step are listed as unassigned, not guessed.</p>")
    for step in FOUR_STEP:
        items = RUN["four_step"][step]
        p.append("<div class='stage'><h3>%s — %d finding%s</h3>"
                 % (esc(step), len(items), "" if len(items) == 1 else "s"))
        if not items:
            p.append("<p class='muted'>No evidence in this run supports this "
                     "step. That is a statement about what was observed, not "
                     "a statement that the step is impossible.</p>")
        else:
            p.append("<table><tr><th>Tool</th><th>Host</th><th>Sev</th>"
                     "<th>Finding</th><th>Why this step</th></tr>")
            for f in items:
                p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                         "<td>%s</td></tr>" % (esc(f["tool"]), esc(f["host"]),
                                               pill(f["severity"], 1).replace(
                                                   " %d" % 1, ""),
                                               esc(f["title"] or f["ref"]),
                                               esc(f["stage_basis"])))
            p.append("</table>")
        p.append("</div>")
    p.append("<div class='stage'><h3>Not assignable to a step — %d finding%s"
             "</h3>" % (len(RUN["unassigned"]),
                        "" if len(RUN["unassigned"]) == 1 else "s"))
    p.append("<p class='muted'>These findings are real but do not name one of "
             "the four steps, so no step is claimed for them.</p>")
    if RUN["unassigned"]:
        p.append("<table><tr><th>Tool</th><th>Host</th><th>Sev</th><th>Finding"
                 "</th></tr>")
        for f in RUN["unassigned"]:
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (esc(f["tool"]), esc(f["host"]),
                        pill_only(f["severity"]),
                        esc(f["title"] or f["ref"])))
        p.append("</table>")
    p.append("</div>")

    # MITRE
    p.append("<h2>MITRE ATT&CK mapping</h2>")
    age = mitre_age_days()
    p.append("<p class='note'>Offline table checked against the live ATT&CK "
             "matrix on %s (snapshot age at run time: %s days; refresh cadence "
             "%d days%s). A mapping describes what a condition would let an "
             "attacker do; it is not evidence that an attacker did it, and it "
             "is not a claim about a specific CVE. Categories with no mapping "
             "claimed: %s.</p>"
             % (ATTACK_VERIFIED_ON,
                "unknown" if age is None else age, MITRE_REFRESH_DAYS,
                " - past the cadence, so ids and names may be stale"
                if age is not None and age > MITRE_REFRESH_DAYS else "",
                ", ".join(ATTACK_NO_MAP)))
    if not RUN["attack_rows"]:
        p.append("<p class='muted'>No finding in this run matches the offline "
                 "mapping table.</p>")
    else:
        by_tactic = {}
        for r in RUN["attack_rows"]:
            by_tactic.setdefault(r["tactic"], []).append(r)
        p.append("<table><tr><th>Tactic</th><th>Technique</th><th>Tool</th>"
                 "<th>Host</th><th>Sev</th><th>Finding</th><th>Basis</th></tr>")
        for tactic in sorted(by_tactic):
            for r in sorted(by_tactic[tactic], key=lambda x: x["id"]):
                p.append("<tr><td>%s</td><td>%s — %s</td><td>%s</td><td>%s"
                         "</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                         % (esc(tactic), esc(r["id"]), esc(r["name"]),
                            esc(r["tool"]), esc(r["host"]), pill(r["severity"],
                                                                 1).replace(
                             " %d" % 1, ""), esc(r["title"] or r["ref"]),
                            esc(r["basis"])))
        p.append("</table>")

    # findings
    p.append("<h2>Findings</h2>")
    p.append("<p class='muted'>Membership is vscan2026's own field: <i>computed</i> "
             "means the installed version can be ordered against the advisory range, "
             "<i>unverified</i> means the bounds cannot be ordered (a git commit id, or "
             "an installed string that is not a version) so the fix cannot be confirmed "
             "from the version — for those rows the Fix column names the advisory's fix "
             "target, not a proven upgrade path. Tools that do not record membership show "
             "an em dash. The Observation column is a plugin's own statement about what it "
             "read on the host it ran on; cannot-decide means the plugin could not settle "
             "the claim, not that the host is clear. Tools that record no observation show "
             "an em dash.</p>")
    for tool in sorted(RUN["by_tool"]):
        items = [f for f in RUN["findings"] if f["tool"] == tool]
        p.append("<h3>%s — %d</h3>" % (esc(tool), len(items)))
        p.append("<table><tr><th>Sev</th><th>Host</th><th>Category</th>"
                 "<th>Finding</th><th>Detail</th><th>Fix</th>"
                 "<th>Membership (the tool's own field)</th>"
                 "<th>Observation (the tool's own field)</th></tr>")
        for f in sorted(items, key=lambda x: (SEV_RANK[x["severity"]],
                                              x["host"])):
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                     "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (pill_only(f["severity"]),
                        esc(f["host"]), esc(f["category"]),
                        esc(f["title"] or f["ref"]), esc(f["detail"]),
                        esc(f["fix"] or "—"),
                        esc(f.get("membership") or "—"),
                        esc(f.get("observation") or "—")))
        p.append("</table>")

    # remediation
    p.append("<h2>Remediation</h2>")
    p.append("<p class='note'>Do first, in severity order:</p><ol>")
    for f in RUN["remediation"]["first"]:
        p.append("<li>%s %s %s — %s%s</li>"
                 % (pill_only(f["severity"]),
                    esc(f["tool"]), esc(f["host"]), esc(f["title"] or f["ref"]),
                    ("<br><span class='muted'>%s</span>" % esc(f["fix"]))
                    if f["fix"] else ""))
    p.append("</ol>")
    if RUN["remediation"]["groups"]:
        p.append("<h3>Grouped actions from the tools' own plans</h3>"
                 "<table><tr><th>Tool</th><th>Action</th><th>Kind</th>"
                 "<th>Resolves</th><th>P0</th><th>P1</th><th>Hosts</th></tr>")
        for g in RUN["remediation"]["groups"]:
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s"
                     "</td><td>%s</td><td>%s</td></tr>"
                     % (esc(g["tool"]), esc(g["action"]), esc(g["kind"]),
                        esc(g["resolves"]), esc(g["p0"]), esc(g["p1"]),
                        esc(", ".join(str(h) for h in g["hosts"]))))
        p.append("</table>")
    if RUN["remediation"]["actions"]:
        p.append("<h3>Per-finding fixes</h3><table><tr><th>Tool</th><th>Sev"
                 "</th><th>Host</th><th>Finding</th><th>Fix</th></tr>")
        for a in sorted(RUN["remediation"]["actions"],
                        key=lambda x: (SEV_RANK.get(x["severity"], 9),
                                       x["tool"], x["host"])):
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s"
                     "</td></tr>" % (esc(a["tool"]),
                                     pill_only(a["severity"]),
                                     esc(a["host"]), esc(a["title"]),
                                     esc(a["action"] or "—")))
        p.append("</table>")

    # hosts
    p.append("<h2>Hosts</h2>")
    if RUN["hosts"]:
        p.append("<table><tr><th>Host</th><th>Recorded by</th><th>MAC</th>"
                 "<th>Vendor</th><th>Class</th><th>Name</th><th>Ports</th>"
                 "<th>Findings</th></tr>")
        for h in RUN["hosts"]:
            p.append("<tr><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s"
                     "</td><td>%s</td><td>%s</td><td>%d</td></tr>"
                     % (esc(h["host"]),
                        " <span class='note'>(this machine)</span>"
                        if h["same_as_local"] else "",
                        esc(", ".join(h["sources"]) or "—"),
                        esc(h["mac"] or "—"),
                        esc(h["vendor"] or "—"), esc(h["class"] or "—"),
                        esc(h["name"] or "—"),
                        esc(", ".join(str(x) for x in h["services"]) or "—"),
                        h["findings"]))
        p.append("</table>")
    else:
        p.append("<p class='muted'>No host data: no stage recorded a host, and "
                 "no prior tool report was read.</p>")

    # gate
    p.append("<h2>Gate audit</h2><p class='note'>%s</p>" % esc(GATE_PHRASE))
    p.append("<table><tr><th>Item</th><th>Value</th></tr>")
    p.append("<tr><td>Gate requested</td><td>%s</td></tr>"
             % esc("yes" if AGG["requested"] else "no"))
    p.append("<tr><td>Gate approved</td><td>%s</td></tr>"
             % esc("yes (%s)" % RUN["approval_collected_by"]
                   if AGG["approved"] else ("declined" if AGG["declined"]
                                           else "no")))
    p.append("<tr><td>Scope</td><td>%s</td></tr>"
             % esc(", ".join(AGG["only"]) or "all ids in this tool's catalog"))
    p.append("<tr><td>Gated work this run performed</td><td>%s</td></tr>"
             % esc("; ".join("%s%s" % (a["id"], " - %s" % a["note"] if a.get("note")
                                      else "") for a in AGG["ran"]) or "none"))
    p.append("<tr><td>Login outcome</td><td>%s</td></tr>"
             % esc("not claimed here: whether a login succeeded is recorded by "
                   "vscan2026.sh's own report, and a gate that was approved but "
                   "could not be executed is listed as none"))
    p.append("<tr><td>Approval forwarded to the tools</td><td>%s</td></tr>"
             % esc("; ".join("%s: %s (%s)" % (x["stage"], x["flag"], x["note"])
                             for x in AGG["passthrough"]) or "none"))
    if RUN.get("cred_handoff"):
        p.append("<table><tr><th>Credential / flags</th><th>Target</th>"
                 "<th>Forwarded</th><th>Why</th><th>Login outcome</th></tr>")
        for h in RUN["cred_handoff"]:
            p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (esc(h["source"]), esc(h["host"] or "no target"),
                        esc("yes" if h["used"] else "no"), esc(h["reason"]),
                        esc(h.get("outcome") or "not reported by the tool's output")))
        p.append("<p class='note'>The login outcome is the sibling tool's own record, "
                 "copied from its output; this report does not decide it.</p>")
    cr = RUN.get("cred_route") or {}
    if cr:
        p.append("<tr><td>Credential route</td><td>%s</td></tr>"
                 % esc("%s - %s" % (cr.get("route"), cr.get("why"))))
    lt = login_tools()
    p.append("<tr><td>Login tool</td><td>%s</td></tr>"
             % esc("vscan2026.sh logs in over ssh%s; available here: ssh %s, "
                   "sshpass %s%s" % (
                       " (sshpass needed for a password)",
                       "yes" if lt["ssh"] else "no",
                       "yes" if lt["sshpass"] else "no",
                       "" if lt["usable_for_password_auth"]
                       else " (" + lt["note"] + ")")))
    p.append("</table>")

    # limitations
    p.append("<h2>Limitations stated by the tools and by this run</h2>")
    if RUN["limitations"]:
        p.append("<ul>")
        for lim in RUN["limitations"]:
            p.append("<li>%s</li>" % esc(lim))
        p.append("</ul>")
    else:
        p.append("<p class='muted'>No limitations were recorded by this run."
                 "</p>")

    # run log tail
    p.append("<h2>Run log (what each tool said)</h2>")
    p.append("<p class='muted'>Full log: %s (one file per run, named with the run "
             "id). Shown here: this run's events, newest last.</p>"
             % esc(RUN.get("paths", {}).get("log", "assess-run.log")))
    p.append("<pre class='note'>")
    tail = RUN["events"][-(2000 if ARGS.verbose else 200):]
    for ev in tail:
        p.append("[%s] %s %s %s\n" % (ev["t"], ev["stage"] or "run",
                                      ev["kind"], esc(ev["text"])))
    p.append("</pre>")
    p.append("</body></html>")
    return "\n".join(p)

# ---------------------------------------------------------------------------
# TUI. It is a progress view, not a different tool: the same pipeline runs,
# and the same report is written. Without a terminal it falls back to plain
# progress lines, and it never claims a count the tools did not print.
# ---------------------------------------------------------------------------
def tui_reason():
    if ARGS.no_tui:
        return "--no-tui"
    if not sys.stdout.isatty():
        return "stdout is not a terminal"
    if not sys.stdin.isatty():
        return "stdin is not a terminal"
    term = os.environ.get("TERM", "")
    if not term or term == "dumb":
        return "TERM is not usable (%s)" % (term or "unset")
    return ""


def interactive():
    reason = tui_reason()
    if reason and ARGS.tui:
        print("refused: --tui needs a terminal (%s)" % reason,
              file=sys.stderr)
        raise SystemExit(2)
    return not reason


def tui_draw(stdscr, running):
    import curses
    stdscr.erase()
    h, w = stdscr.getmaxyx()

    def put(y, text, attr=None):
        if y < 0 or y >= h:
            return
        try:
            stdscr.addnstr(y, 0, text, max(w - 1, 1), attr or curses.A_NORMAL)
        except curses.error:
            pass

    put(0, "orchestrate2026 v%s — one-stop assessment" % APP_VER,
        curses.A_BOLD)
    put(1, "stages: %s" % ",".join(RUN["stages_list"]))
    row = 3
    for s in RUN["stages"]:
        counts = (s.get("counts") or {})
        line = "  %-7s %-18s %s" % (s["stage"], str(s["status"])[:18],
                                    " ".join("%s=%d" % (k.upper(), counts[k])
                                             for k in SEV_ORDER if counts.get(k)))
        put(row, line)
        row += 1
    if running:
        put(row, "  (running)")
    else:
        put(row, "  finished: %s" % ", ".join(
            s["stage"] for s in RUN["stages"]))
    row += 1
    if AGG["requested"]:
        put(row, "gate: %s" % ("approved" if AGG["approved"] else
                               ("declined" if AGG["declined"] else "not approved")))
        row += 1
    if RUN["limitations"]:
        put(row, "limitations: %d recorded" % len(RUN["limitations"]))
        row += 1
    row += 1
    put(row, "log (newest last):", curses.A_BOLD)
    row += 1
    log = RUN["events"][-max(h - row - 1, 1):]
    for ev in log:
        if row >= h - 1:
            break
        put(row, "[%s] %s %s" % (ev["t"], ev["stage"] or "run",
                                 ev["text"][:max(w - 12, 1)]))
        row += 1
    put(h - 1, "[q] stop  |  %s" % ("running" if running else
                                    "exit code %d" % RUN["exit_code"]),
        curses.A_DIM)
    stdscr.refresh()


def tui_main(stdscr):
    import curses
    curses.curs_set(0)
    stdscr.nodelay(True)
    box = {"code": 0}
    t = threading.Thread(target=lambda: box.__setitem__("code", pipeline()),
                         daemon=True)
    t.start()
    while t.is_alive():
        tui_draw(stdscr, True)
        ch = stdscr.getch()
        if ch == ord("q"):
            STOP.set()
            break
        time.sleep(0.05)
    t.join(5)
    box["code"] = box["code"] or RUN["exit_code"]
    tui_draw(stdscr, False)
    time.sleep(0.4)
    return box["code"]


def main():
    parse_args()
    if ARGS.list_aggressive:
        print_catalog()
        return 0

    RUN["interactive"] = interactive()
    if not RUN["interactive"]:
        print("[*] TUI not used (%s); plain progress lines instead."
              % tui_reason(), flush=True)

    if AGG["requested"]:
        if not sys.stdin.isatty() and not ARGS.auto_approve:
            print_catalog()
            AGG["declined"] = True
            add_limit("the gate was requested but approval could not be "
                      "collected (stdin is not a terminal), so the gated part "
                      "did not run.")
        else:
            approve_gate()

    if RUN["interactive"]:
        try:
            import curses
            return curses.wrapper(tui_main)
        except Exception as e:                  # no terminal, no curses
            print("[!] TUI failed (%s); falling back to plain progress." % e)
            RUN["interactive"] = False
            return pipeline()
    return pipeline()


if __name__ == "__main__":
    raise SystemExit(main())

ORCH_PY_BUNDLE_2026
# The core runs from a temp file, so the sibling tools' directory has to come
# from the wrapper, not from __file__.
ORB_DIR=$(cd "$(dirname "$0")" && pwd) && export ORB_DIR
python3 "$ORB_TMP" "$@"
exit $?
