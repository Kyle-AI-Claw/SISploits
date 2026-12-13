# orchestrate2026 — one-stop assessment runner (TUI)

Version 1.2.3 (2026-12-12): the observation layer of vscan2026 is carried the same way.
vscan2026's plugin honesty line joins the limitations section verbatim, and every vscan
finding that an observation plugin covered keeps the plugin's own statement — id and
verdict, in the plugin's words — as the `observation` field, shown in the findings table
and as a CSV column. An entry that says `cannot-decide` is copied as `cannot-decide`; the
combined report does not convert an observation into a verdict, and tools that record no
observation show an em dash. Suite: 72 checks, all passing.

Version 1.2.2 (2026-12-11): what a tool could not decide is not decided here. Each
tool's own honesty lines (vscan2026's membership line and cache line) are carried
into the limitations section verbatim, every vscan finding keeps its own
`membership` field, and that field is shown in the findings table and as a CSV
column: `unverified` means the advisory bounds cannot be ordered against the
installed version (git commit ids), so the Fix column names the advisory's fix
target, not a proven upgrade path.
1.2.1 (2026-12-11). Added after the assumptions were walked through: the MITRE section states the snapshot age and the monthly refresh interval, and calls out a table past that interval as possibly stale. 1.2.0 changed after the end-to-end testing: the
credential reaches vscan2026.sh through the environment (`VSCAN_SSH_PASS`) when the
tool being called reads that variable, with the command-line route as a fallback and
the reason printed when the tool cannot read it; the run log is one file per run; a
rebuild run records the prior outputs it read. Earlier 1.1.0 changes: a second gated
id `ssh_scan` for the SSH credential flags, the login dependency (`ssh` / `sshpass`)
being checked before a credential is handed over, tool-gate flags such as
`--credential-check` counting as requesting the gate, approval forwarded without
widening scope, the hosts view built from every tool that recorded a host, and a
loopback target stated as the same machine counted a second time.

The fourth tool in the SISploits family (see `DeveloperNotes.txt`):

1. `vscan2026.sh` — CVE vulnerability scanner
2. `cfgscan2026.sh` — configuration / best-practices scanner
3. `netmap2026.sh` — network discovery and mapping
4. `orchestrate2026.sh` — **this**: walks the run, calls the other three in the
   backend, shows what each one is reporting as it arrives, and writes one
   combined assessment report

It sends nothing on the network itself. Every packet is sent by the three tools
it calls, under their own rules, their own budgets and their own gates. This tool
has exactly one action of its own: passing a credential that `cfgscan2026.sh`
already verified to `vscan2026.sh` for an authenticated scan. That action is
gated, because logging in creates a session and writes an authentication log
entry on the device — the only step in the family that changes state on a target.

## Quick start

```bash
./orchestrate2026.sh                          # full assessment, TUI
./orchestrate2026.sh --no-tui                 # plain progress lines, same run
./orchestrate2026.sh --dry-run                # print the exact commands, run nothing
./orchestrate2026.sh --stages netmap,cfgscan,report
./orchestrate2026.sh --stages report          # rebuild the combined report from
                                              # outputs already in --output-dir
./orchestrate2026.sh --hosts-file hosts.txt   # skip the netmap stage, use this file
./orchestrate2026.sh --credential-route env    # password via VSCAN_SSH_PASS, out of
                                               # the process list (argv if the tool
                                               # cannot read it)
./orchestrate2026.sh --list-aggressive        # this tool's own gated catalog
```

Exit codes: **0** = no HIGH/CRITICAL in the combined assessment, **1** =
HIGH/CRITICAL present, **2** = error, refused input, or a flag that would have
done nothing. A tool that refuses something (its own exit 2) makes this run exit
2 as well.

## The run

Four stages: `netmap`, `cfgscan`, `vscan`, `report`.

1. **netmap** — discovery and mapping. Its own outputs are kept in the output
   directory, including `netmap-hosts.txt`.
2. **cfgscan** — receives `netmap-hosts.txt` as its `--hosts` input, so it checks
   this host plus the hosts netmap recorded as answering, with its own budgets
   (8 attempts per channel, 40 total, 1 s delay — its own defaults, not changed
   here).
3. **vscan** — runs once per target: this host first (`local`), then each host
   that answered a probe. If a credential cfgscan verified is an SSH one **and**
   the gate is open, that target is scanned authenticated; otherwise the target
   is scanned unauthenticated and the report says the credential was not used.
   Only `type == "ssh"` channels can be used, because vscan authenticates over
   SSH.
4. **report** — the combined assessment: findings, remediations, MITRE ATT&CK
   mapping, the four-step breakdown, hosts, gate audit, limitations, run log. The
   hosts view lists every host any tool recorded and names which tool saw it, so a
   run that skipped the netmap stage still shows its hosts.

A stage that is skipped but whose output already exists in `--output-dir` is read
as input, so `--stages report` re-reports a prior run without rescanning.

Targets come from netmap's own report; with no netmap output the `--hosts-file`
entries are used. `--max-targets` (default 20) caps how many targets are run, and
the cap is stated in the report when it bites.

## The gated actions

Two ids, both about logging in, which is the only step in the family that changes
state on a device:

- `auth-scan` — hand a credential `cfgscan2026.sh` already verified to
  `vscan2026.sh` for an authenticated scan.
- `ssh_scan` — forward the SSH credential flags given to this tool
  (`--ssh-user` / `--ssh-pass` / `--ssh-key`) so vscan logs in with them.

The catalog prints with the operational impact before anything runs, and approval
is collected once here (typed `APPROVE`, or `--auto-approve` where authorized) and
forwarded to the tools as `--auto-approve` so the same question is not asked three
times.

- Requesting a gated action is not approving it. If the gate is not open, nothing
  gated runs, the report says so, and the run continues. A flag whose execution
  needs the tool's own typed approval (`--credential-check`) counts as requesting
  the gate; without approval the run says the approval could not be collected
  instead of approving it silently.
- Declining is not an error: the credential is reported as available but unused,
  and the target is scanned unauthenticated.
- Approval does not widen scope: `--aggressive` reaches a tool only when the user
  asked for it, and the report states the scope separately.
- An approved gate still has to be executable. `ssh` is needed for any connection
  and `sshpass` for a password, and that is checked before a credential is handed
  over; when it is missing, the flags are not forwarded, nothing is recorded as
  executed, and the report names the missing dependency rather than claiming a
  login happened. Whether a login actually succeeded is the sibling tool's own
  record, not this tool's claim.
- `--aggressive` and `--aggressive-only` are forwarded to the tools that are
  running when they were asked for; each tool validates the ids it executes and
  keeps its own catalog.
- The login also writes the target's host key to `~/.ssh/known_hosts` on first
  contact, which is a change outside this tool's output directory. The catalog
  states it before anything runs, and the report states it when a login is
  attempted.
- A password goes through the environment (`VSCAN_SSH_PASS`) when the tool being
  called reads it; otherwise the run uses the command line and says why, because a
  route the tool does not read would silently drop the credential. `--credential-route
  argv` forces the command line. `vscan2026.sh` names which route it saw, and the
  report copies that. `--ssh-key` remains the safer route.

## TUI

Curses in the main thread, the pipeline in a worker thread: the stage list, what
each tool is saying line by line, and the exit code at the end. `q` stops the run.

- If stdout is not a terminal it falls back to plain progress lines, and says why.
- `--tui` without a terminal is refused (exit 2) rather than pretending.
- `q` is recorded as a stop: the stage that did not run is named, the targets that
  were not scanned are named, and the report is still written.
- The approval prompt happens before curses starts, so typed input is not read
  through the screen.

## Forwarded flags, and no inert flags

Flags belong to the stage that executes them. A flag for a stage that is not
running is refused with exit 2 instead of being quietly ignored — so `--sniff 4`
with `--stages netmap,report` is fine, and `--quick` with `--stages netmap,report`
is refused. `--hosts-file` is refused when neither cfgscan nor vscan is running.
Every documented flag maps to code: nothing is parsed and then dropped.

## Outputs

In `--output-dir` (default `./assess_out`):

- `assess-report.json` — structured result, including per-stage counts, the
  four-step rows with the basis for each, the MITRE rows, remediation groups, the
  gate audit, limitations, tool versions and the run log
- `assess-report.html` — the combined assessment report
- `assess-findings.csv` — one row per finding across the three tools, with the
  tool's own membership column (empty for tools that do not record it)
- `assess-run-<run id>.log` — what was planned and what each tool said, one file per
  run (`--log` overrides the name)
- plus each tool's own files in the same directory (`netmap-*`, `cfgscan-*`,
  `vscan-*`), so the per-tool reports stay next to the combined one

One log file per run, so the evidence of one run is not mixed with another's. A
rebuild (`--stages report`) writes its own file and records the prior outputs it read.
When the same file name is used twice — two runs in the same second, or `--log` pointing
at a file already used — the run appends instead of replacing and says so.
`-q` only stops echoing; the log still records every line, and colour codes are
stripped because the tools' output is read as text here.

## How the numbers are kept honest

- Counts are each tool's own `counts` field. vscan writes priority buckets
  (P0–P3), and they are shown as it wrote them, not converted to severities.
- A finding that names no step stays unassigned. The four-step mapping is not a
  guess: a term in the finding's own text wins, then the tool's own category;
  the "why this step" column names the basis. Findings that name neither are
  listed as unassigned.
- An empty step is stated as "no evidence in this run supports this step" — a
  statement about what was observed, not a claim that the step is impossible.
- MITRE ATT&CK is an offline table checked against the live matrix on 2026-12-11
  (including the Defense Impairment tactic and the T1562 → T1685 renumbering). A
  mapping says what a condition would let an attacker do; it is not evidence that
  anything was done, and it is not a claim about a specific CVE. Categories with
  no mapping are named in the report rather than forced into one.
- A stopped stage contributes nothing unless it wrote its report. Each tool writes
  its report at the end of a run, so `--stage-timeout` is stated as what happened:
  the tool was stopped, it wrote no report, and this combined report contains no
  findings from that run. The stop reaches the tool's own process, not just the
  bash wrapper; a tool that ignores the stop signal is reported as killed.
- `--stage-timeout` is a wall clock per tool run (default 600 s); 0 or negative is
  refused.
- A gated id is recorded as executed only when this run actually carried it out —
  forwarded a credential or the SSH flags. A gate that was approved but could not
  be executed (sshpass missing, for example) is listed as nothing executed, and the
  login outcome itself is left to the tool that performs the login.
- A target that is this machine is stated as the same system counted a second time,
  so the combined totals do not read as two devices.
- Nothing is re-scored: severity is only brought to one spelling, and each tool is
  read with its own field names.
- A tool's own honesty statements are copied, not restated: the membership line, the
  cache line and the plugin observation line appear in the limitations section as the
  tool wrote them, and a finding whose membership the tool could not compute is reported
  as unverified here too — the combined report cannot claim more than the tool that
  produced the finding claimed. The same applies to an observation plugin: a finding
  carries the plugin's own verdict, including `cannot-decide`, in an `observation`
  column, and this report adds no verdict of its own.
- Input that cannot be honoured is refused with exit 2.

## Testing status

`tests/run_tests_orch.sh`: **72 checks, all passing** (2026-12-12). It runs three
stubs that mimic each tool's published interface (the JSON each one writes, the
field names each one uses), plus a stub that ignores the stop signal. The checks
cover: the core compiles; the gated catalog matches the gates implemented; the
usage block matches the parser; every accepted flag has its own help text; no flag
is parsed without being used; the forward-flag guard and the value guards;
`--dry-run` writes nothing; the plan shape (hosts file handed to cfgscan, one run
per target); the missing-sibling check; gate refusal, approval and the passthrough
audit; a verified non-SSH credential reported as unusable; the login dependency
being checked before a credential is handed over, so an approved gate that cannot
be executed is not claimed as executed; the SSH credential flags not being
forwarded without approval, being forwarded for key auth when approved, and not
being forwarded for a password when `sshpass` is missing; a tool-gate flag
(`--credential-check`) counting as requesting the gate and the approval being
forwarded without widening scope; the hosts view listing hosts recorded by any tool
and naming which tool saw them; a loopback target stated as the same machine counted
a second time; the credential route is used only when the tool being called can read
`VSCAN_SSH_PASS`, and the route the tool actually saw is reported by a stub that reads
it; per-tool field names and own-document versions; exit codes 0/1/2
including a tool's own refusal; the hosts file read with cfgscan's own rule; the
`--max-targets` cap; the four-step mapping cannot fabricate a step and its rows plus
unassigned equal the findings; MITRE table integrity against the verified ids, its snapshot age and the 31-day cadence (a table past the cadence is reported as possibly stale, a table inside it is not); honest
MITRE and empty-step wording; the required views and their named columns; that a
tool's own membership claim reaches the JSON, CSV and HTML verbatim, and that a plugin
observation and its honesty line reach them verbatim too (a stub finding carrying a
plugin verdict is copied as the plugin wrote it, a tool with no observation shows an em
dash, and the observation column is named in the HTML and CSV); TUI refusal
and fallback; the run log (one file per run named with the run id, each file holding
only its own run's lines, appending when the same file name is used twice, order,
colour codes stripped, `-q` does not erase it); the stage timeout reaching the tool
itself; `--stages report` rebuild; per-target runs and which run was invoked with a
credential; `q` at stage level and mid-run. The checks that need a known login
capability use a fixed PATH of
symlinks (bash, python3, ssh, mktemp, cat, dirname, rm), so they do not depend on
what is installed on this host.

Checks added after the end-to-end testing: the login outcome is copied from the
tool's own output rather than claimed here, and a target that is this machine is
recorded as no login because the local inventory was used; the `known_hosts` side
effect is stated in the catalog and in the report when a login is attempted; the
credential route is used only when the tool being called can read the variable, and
falls back to the command line with the reason printed when it cannot; the route the
tool actually saw is checked by a stub that reports it, and the gate audit names the
route used; the four-step rows name the finding they came from, so a mapping is
traceable.

Addresses in the run records below are written as roles, so the repository does not name a
live network: **this host** is the machine the tools ran on, **the resolver** is the address that
answered DNS. The counts are exactly as measured.

Live pipeline run on this host (2026-12-11, `--quick`, `--max-targets 2`,
`--credential-check --auto-approve`, netmap budget 15 hosts / 12 ports / 60 s):
netmap 60.9 s, cfgscan 27.6 s on 3 hosts, vscan 56.6 s over 2 targets (`local` and
the resolver). 4156 findings (294 critical, 1362 high, 1191 medium, 81 low, 1228
info), four-step 33 / 86 / 1 / 43 with 3993 unassigned, 205 MITRE rows, 4 host rows
(3 from netmap plus `local` from vscan, each naming which tool saw it), exit 1. The
credential module ran with approval and found no auth surface, so nothing was
handed over and the report said that instead of implying a test was done. Four-step
bases in that run: `category:services`, `category:web`, `term:anonymous`,
`term:remote code execution`, `term:setuid`, `term:sudo`, `term:cron`,
`term:cleartext`, `term:unencrypted`, `term:amplif`, `term:encrypt`,
`term:privilege escalation`. Tool versions read from each tool's own document:
netmap 1.0.0, cfgscan 2.0.0, vscan 2.2.0.

Live credential-handoff run (2026-12-11), against a fixture service created for the
test rather than a device: a loopback HTTP server that accepts one credential
(`admin/admin`), so the verified credential came from the real `cfgscan2026.sh` and
not from a stub. With `--credential-check --auto-approve` the approval was forwarded
without widening scope, cfgscan recorded 1 attempt and 1 success, and the handoff was
reported as not usable because the channel type is `basic` while vscan authenticates
over SSH only; nothing was recorded as executed, and the loopback target was stated
as the same machine counted a second time. Re-run on 2026-12-11 with a clean fixture
on a free port: the same 1 attempt / 1 success, with the fixture's own `200` response
line as the evidence behind `cred.successes_list`.

Login path, exercised with the real tools after `sshpass` was installed (2026-12-11,
with approval): one login attempt against loopback through `--ssh-user` and
`--ssh-pass`. The gate recorded the flags as forwarded, `vscan2026.sh` performed the
login, and the report copied its own record of the outcome — `SSH auth failed:
<the local account>@127.0.0.1: Permission denied (publickey,password).` — rather than claiming a
login. The `local` target in the same run is recorded as no login, because the tool
used the local inventory there. The password reached the tool through the environment,
not the command line, and the run log shows the credential route as `env`. The test
left one line in `~/.ssh/known_hosts`, which is the side effect the catalog states.

Per-run log verified live on 2026-12-11: a run wrote its own `assess-run-<run id>.log`,
and a following `--stages report` wrote a second file that recorded the prior outputs it
read. In that run cfgscan refused an empty hosts file (its own exit 2, so the run exited
2), and the rebuild listed only the stages whose outputs existed — a stage that produced
nothing contributes no row, and the rebuild run's log does not contain the earlier run's
lines.

An earlier capped pipeline run (same day, `--max-targets 1`, budget 12 hosts / 12
ports / 40 s) gave the same finding totals: 4156, four-step 33 / 86 / 1 / 43,
205 MITRE rows, 3 host rows, exit 1.

A separate live check of the stop path: netmap was stopped at 6 s of a 6 s budget,
wrote no report, the report named that run as contributing nothing, and no tool was
left running. This is the fix for the earlier live run, where the stop signal only
reached the bash wrapper and the tool kept running to its own budget while the
report claimed its findings were partial.

## Not yet verified here

- A login has been attempted here (one attempt, against loopback, and it failed), so
  the path through the gate, the dependency check and the tool's own login record is
  exercised. A *successful* login has not been observed on this host: it needs a
  credential that works, which would mean adding a key to `~/.ssh/authorized_keys` —
  a change to your account, so it was not done.
- `nmap` is not installed. netmap and cfgscan use standard-library sockets, so this
  only limits cross-checking their results.
- Raw-socket parts of the netmap stage need `sudo -n`; unprivileged runs degrade
  honestly, and the report names what was not attempted.
- Live runs used capped budgets, so the "every host that answered" path is
  exercised at 3–4 hosts, not at a full /24.

## Assumptions

Confirmed with you on 2026-12-11:

- Approval is collected once here and forwarded as `--auto-approve`, so the same
  question is not asked per tool.
- The password reaches `vscan2026.sh` through the environment (`VSCAN_SSH_PASS`)
  rather than the command line, with the same approval; the run falls back to the
  command line when the tool being called cannot read the variable, and says why.
- The run log is one file per run, named with the run id.
- `sshpass` installed and a login tested: one attempt against loopback, which failed.
  The attempt left one host key in `~/.ssh/known_hosts`, and that file was removed at
  your request.
- A loopback target is labelled as the same system counted a second time, not skipped
  as a duplicate.
- The MITRE snapshot is refreshed monthly, and a run reports the snapshot's age and
  says when it is past that interval.
- MEDIUM does not trigger exit 1 in CI: exit 1 stays HIGH/CRITICAL, so the telnet
  finding on the resolver does not fail a pipeline by itself.

Still to confirm:

1. The script name and the output names (`assess-report.*`, `assess-findings.csv`,
   `assess-run-<run id>.log` in `./assess_out`).
2. This tool owns the login actions only (`auth-scan` for a credential cfgscan
   verified, `ssh_scan` for the SSH flags given to this tool); the siblings keep their
   own catalogs and gates. A flag whose execution needs the tool's own typed approval
   counts as requesting the gate.
3. Only SSH-type verified credentials are passed to vscan, because vscan authenticates
   over SSH.
4. vscan runs once per target (this host first, then each host that answered), with
   `--max-targets` 20 and `--stage-timeout` 600 as defaults — netmap's own budget is
   420 s, so a longer per-tool timeout only matters when a tool exceeds its own budget.
5. The four-step breakdown is an interpretation of what a finding names, not a claim
   that any attack happened; findings that name no step stay unassigned.
6. A flag for a stage that is not running is refused rather than ignored.
7. Approval does not widen scope: `--aggressive` is forwarded only when it was asked
   for, so approving the login action does not turn on gated checks the user did not
   request.
8. A gated id is recorded as executed only when this run carried it out, and the login
   outcome is the sibling tool's record; this report does not claim a login succeeded.
9. cfgscan questions from 2026-12-07, still open: credential-check gate granularity,
   attempt budgets (8 per host / 40 total / 1 s per attempt), and the app-aware IDOR
   mode.
