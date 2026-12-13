# vscan2026 — simple vulnerability scanner for blue/purple teams

One file. Run it. It scans a computer (this one, or another host over the
network) for vulnerabilities and tells you what needs fixing, ranked by how
urgent it is. It is **read-only**: it looks, it reports, it changes nothing.
No exploit payloads, nothing is "attacked". Safe to run in production.

Version 2.3.0 (2026-12-11): the patch layer now states what it can and cannot
decide. Advisory bounds that are git commit ids are no longer ordered as if they
were versions, findings whose membership cannot be computed are labelled
`membership: "unverified"`, and the console, the report header and the JSON state
the counts. Snap packages are read read-only from `snap list`, the transitional dpkg
shim is no longer treated as a version, and dpkg comparisons honour epochs.
2.2.1 (2026-12-11): a password can be taken from the environment
(`VSCAN_SSH_PASS`) instead of `--ssh-pass`, and the tool reports which route it
saw.

---

## Quick start (3 commands)

```bash
chmod +x vscan2026.sh
./vscan2026.sh --update          # 1. fill the CVE cache (one-time, ~30 min
                                 #    without an NVD API key; seconds-to-minutes
                                 #    afterwards with --update-inc)
./vscan2026.sh                   # 2. scan this computer
```

Open the HTML file it prints at the end. That's it.

## Everyday use

```bash
./vscan2026.sh                       # scan the computer you're sitting at
./vscan2026.sh 10.0.0.5              # scan a remote host (read-only probes)
./vscan2026.sh --tui                 # menus that walk you through it
./vscan2026.sh --update-inc          # fast cache refresh (new/changed CVEs)
./vscan2026.sh --cache-info          # how old is my cache? is it stale?
```

Most-used options:

| Option | What it does |
|---|---|
| `10.0.0.5` | scan that remote host instead of this one |
| `--tui` | interactive walkthrough (asks a few questions) |
| `--min-cvss 7` | only report medium-and-worse issues (default: everything) |
| `--report FILE` / `--json-out FILE` | where to put the report(s) |
| `--ports 22,80,443,8000-8100` | which TCP ports to probe remotely |
| `--ssh-user ops --ssh-key ~/.ssh/id_ed25519` | log into the remote host and check installed packages properly (much more accurate) |
| `-v` / `-q` | more / less output |

The scan exits with **code 1** when there are P0/P1 findings — handy for cron.

## The CVE cache (the only "installation" step)

The scanner reads vulnerability data from a folder that lives **next to the
script** — `vscan2026_data/` sits in the same folder as `vscan2026.sh` and
holds the cache files (`cve_cache.json`, `kev.json`, `distro_status.json`).
A `detections.json` file ships next to the script as well. Copy the folder
and the two files anywhere and it works there. The script **never updates
the cache on its own** — only when you ask:

- `--update` — full refresh (all years of CVEs; use `--since 2019` to limit)
- `--update-inc` — quick top-up: only CVEs published or corrected since the
  last pull, plus the distro "what version fixes this CVE" data
  (recommended every few days)
- `--cache-info` — shows when the cache was pulled, what it covers, and
  whether it is stale

Every scan and every report tells you the cache age. If your script folder
is read-only, set `VSCAN_CACHE_DIR=/some/writable/dir` to put the cache
elsewhere. Old cache locations are migrated automatically the first time
you run v2.2.0+.

## Why the numbers are realistic (v2.2.0)

Version numbers alone lie about Linux packages: a distro kernel called
`7.0.0-44-generic` may already contain fixes that upstream applied in
`7.0.1`, because the distro backported them. So the scanner adds three
reality checks:

1. **Distro advisory data (Ubuntu USN).** When you run `--update-inc` on an
   Ubuntu host, it downloads the official list of "this CVE is fixed in
   package version X on release Y" (source-package level, so cloud-flavor
   kernel fixes never masquerade as your generic kernel's fix). Findings
   whose installed version is at or above the fixed version are **dropped
   as patched**; findings below it become **CONFIRMED** with the exact
   version to upgrade to; anything the distro data does not cover is
   downgraded to **POTENTIAL** (a human check).
2. **Ubuntu CVE tracker verification (targeted).** The USN feed cannot say
   "not affected". For the highest-priority confirmed findings the scanner
   consults the per-CVE Ubuntu tracker (cached in
   `vscan2026_data/tracker_status.json`): `not-affected` findings are
   dropped, released fixes confirm or drop them, "fix needed" keeps them.
   For upstream-installed tools (pip/npm) only platform-level
   not-affected verdicts (e.g. "Windows-only vulnerability") drop a
   finding.
3. **Extra detection checks** (`detections.json`). For a few kernel CVEs
   the version alone is meaningless — the attack path needs a specific
   kernel module. The scanner checks (read-only) whether e.g. the
   `algif_aead` module is loaded or built into your kernel, and drops
   findings whose attack path cannot exist on your system.

## Reading the report

- **P0** — actively exploited in the wild (CISA KEV) and present here. Fix
  now; the KEV due date is shown.
- **P1** — high severity or confirmed present. Fix this cycle.
- **P2** — schedule it. **P3** — monitor.
- Each finding shows its **confidence**: `VERIFIED` (a live service showed
  the vulnerable version), `CONFIRMED` (installed package version is inside
  the advisory's range, or the distro says you lack the fix), or
  `POTENTIAL` (needs a human check). Every finding has a **"How to fix"
  dropdown**, and the **Mitigation plan** tab ranks the few actions (e.g.
  "upgrade kernel", "upgrade nginx") that clear the most risk first.

## Repo layout

- `vscan2026.sh` — the tool
- `detections.json` — extra read-only checks for version-insufficient CVEs
- `vscan2026_data/` — the CVE/KEV/distro caches (created by `--update`)
- `tests/run_tests.sh` — automated test suite (`bash tests/run_tests.sh`)
- `versions/` — archived older releases for rollback/diffing (kept outside the published
  repository; the data cache in `vscan2026_data/` is not committed either)
- `NOTES.md` — technical design notes (why it works the way it does)

## Honest caveats

- Kernel advisory ranges whose bounds are **git commit ids** cannot be ordered
  against a released version, so range membership is not computable from
  `uname -r`. Those findings are reported as **unverified** (membership
  unknown), never as a computed match, and the report says how many are in that
  state. Only the distro's own advisory (Ubuntu tracker/USN) can settle them;
  the tool uses what is already in its tracker cache, and the tracker pass is
  capped (`TRACKER_MAX_KERNEL_FETCHES`) so a scan stays fast. On this host the
  cached pass settled nothing: the cache holds 66 CVEs and none of the
  membership-unverified findings is among them, so the report prints that as the
  count rather than implying a verdict. On a current
  Ubuntu kernel expect a large unverified/potential list and **no kernel
  P0/P1**.
- pip/npm-installed packages follow **upstream** fix versions, not your
  distro's backports: a pip package can correctly report vulnerable even
  when the distro's copy of the same version is patched.
- Snap-installed packages are read read-only from `snap list`, and the snap's
  own version is compared against upstream advisory ranges. The transitional
  dpkg shim (`1:1snap1-0ubuntu9.1`) is packaging metadata, not a version: it is
  no longer ordered against fix versions, so a snap that is ahead of the fix is
  no longer reported as vulnerable.
- Package versions are compared with dpkg semantics (epoch first) for distro
  fixes; against an upstream advisory range the epoch is dropped because it is
  packaging metadata, not part of the upstream version.
- Remote (network-only) scanning sees only what services advertise. For
  encrypted or login-only services, use `--ssh-user` or run the script on
  the host itself.
- The SSH authenticated mode was exercised once on 2026-12-11 (one attempt
  against loopback, and it failed: there is no working credential on this host),
  so a *successful* login is still unverified here. A login is not read-only on
  the target: it creates a session, writes an authentication log entry, and on
  first contact writes the target's host key to `~/.ssh/known_hosts`.
- A password can come from the environment (`VSCAN_SSH_PASS`) instead of
  `--ssh-pass`, which keeps it out of the process list. The tool names which
  route it actually saw in its output and in the JSON
  (`credential_source`), so a route that would silently drop the credential
  cannot be mistaken for a working one. `--ssh-key` is still the safer route.

## Observation plugins (v2.4.0) — the data file is the authority, not the guess

The speculative part of a scan is now backed by recorded observations instead of by the
scanner's own inference. `detections.json` is format 2: `checks` (the curated checks),
`plugins` (47 entries across 44 products) and `manual_verification` (what a human checked,
with dates). A plugin is a **read-only observation** of one of five kinds:

| kind | what it can answer | what it cannot answer |
|---|---|---|
| `version_identity` | whether the program's own reported version equals the recorded package version | whether that version is inside an advisory range |
| `tracker_status` | the distro's own status for the CVE on the release the host reports, from the existing cache | anything not in the cache, or a release other than the host's |
| `attack_path` | whether the code path exists on the running kernel, for the CVEs the catalog has data for | the path for a CVE the catalog has no record of |
| `runtime_source` | which install the finding rests on (snap, pip, npm) | whether that install carries the fix |
| `data_fact` | whether a data file (KEV) lists the CVE | whether this host is affected by it |
| `version_bound` | whether the advisory bounds can be ordered at all | membership when the bounds are commit ids |

A plugin settles a claim only when its kind is the authority for the claim; otherwise the
finding stays unverified and the plugin records the manual verification step for it. Every
medium-and-above finding that a plugin covers carries that step, and the report prints the
counts as they were measured, including what could not be decided. Three semantics that
would otherwise read as facts are handled explicitly:

- Packaging decoration (`epoch`, `~dfsg`, the distro suffix) is stripped before comparing,
  and zero-padded segments are compared by version order, so screen's `4.09.01` is the same
  release the package calls `4.9.1`.
- A program that names itself a different product is not this product's version: `sudo` here
  is `sudo-rs 0.2.13`, and `ca-certificates` has no program of its own (openssl answers).
  Those are recorded as `different-program`, not as a mismatch.
- Two recorded mismatches are genuine, and they are recorded as observations with the
  package that owns the binary: `/usr/bin/coreutils` belongs to `rust-coreutils` (0.10.0)
  while the `coreutils` package is 9.5; `/usr/bin/python3` is `python3.14` from
  `python3.14-minimal` (3.14.4) while the recorded version is the `python3` package
  (3.14.3-0ubuntu2).

Flags: `--update-cve-data` writes what the plugins observed into the data file (only the
`observed` block of an existing plugin, plus a `verified: false` entry for a product that
has speculative findings but no plugin of its own); `--dry-run` writes nothing and prints
what it would have written; `--no-plugins` skips the layer. A plugin added by a run is
always recorded as unverified — a run cannot certify itself.

Measured on 2026-12-12 on this host (the run is recorded in `detections.json` under
`manual_verification.coverage.measured_run_2026_12_12`): 47 plugins,
15,136 observations applied to 5,417 findings — settled by an authority **0**, stated as a
fact that cannot decide the fix 98, version identity 427 (34 did not match the recorded
string, 2 came from a program that names itself a different product), attack path 0 (the
catalog is scoped to `CVE-2026-31431`), bounds orderable 1,174, could not decide 13,435;
8,320 medium-and-above findings carry the manual verification step. The honest conclusion is
that on this host the plugin layer records facts and does not settle membership; the
numbers are printed as measured, not as verdicts.

## Release guard (v2.4.1) — the distro cache is authority for one release only

`distro_status.json` holds fix rows for one release codename. Before v2.4.1 every host was
judged by those rows, so a host running a different release could be called patched by a fix
version published for another release. `authority_release()` now resolves the release per host
from that host's own inventory (`VERSION_CODENAME`), and the rule is:

- a host reporting a codename different from the cache's is **not** confirmed or dropped from
  the cached rows: the finding stays POTENTIAL, carries `distro_release`, and the evidence names
  both releases;
- tracker verdicts are read for the release the host runs, and each verdict names the release
  it was read from;
- cached tracker rows are not carried across releases — a finding is settled only when the cache
  holds rows for the release that host reports;
- a host that reports no codename is judged against the cached release, and the tool states
  that as an assumption instead of presenting it as authority.

Measured on 2026-12-13 (recorded in `detections.json` under
`manual_verification.distro_release_guard_2026_12_13`): with the cache pointed at a fixture
release that is not this host's, 4,395 findings were guarded by the USN pass (4,388 remain, all
potential, none confirmed or dropped from the cached rows), 8 tracker verdicts were read for
this host's own release, and 2,562 findings were guarded in the cached-tracker pass, 0 settled
because the cache holds no rows for the host's release. With the cache release set back to this
host's codename the guard does not fire and the v2.4.0 numbers are unchanged.

## Testing status (honest)

- `bash tests/run_tests.sh`: 17 checks, all passing (55 unit tests + integration
  with a synthetic cache, live HTTP fingerprinting, cache portability, TUI smoke,
  the two credential-route checks that name which route the tool saw, two release-guard
  checks (a host reporting another codename is not judged by the cached rows; the same
  cache still applies when the host reports that codename), and three
  plugin checks: the catalog is format 2 with read-only kinds and a recorded manual
  step for every medium-and-above finding; `--dry-run` writes nothing and reports
  what it would have written; the write path records observations and marks a
  run-added entry unverified; and every flag documented in `--help` is read by the
  code (the three new ones included). The plugin unit tests drive the observations with
  canned results, so the verdict logic is checked without reading this machine's
  caches, and they assert that a plugin never reports `settled` unless it is the
  authority for the claim.)
- The accuracy layers were verified against live authoritative data on a
  fully-patched Ubuntu host: every P0/P1 CONFIRMED finding was cross-checked
  against the Ubuntu CVE tracker, the USN feed, NVD ranges, and PyPI/nodejs
  release data (details in `NOTES.md` section 8). Known-exploited (KEV)
  findings get the strictest treatment: unverified KEV findings stay P0.
- On 2026-12-11 the patch findings were re-checked by hand. A random sample of
  40 kernel findings was compared with the Ubuntu CVE tracker for this host's
  release: 24 of 40 were wrong under the old logic (16 already fixed in the
  running kernel, 8 marked `not-affected`), 11 genuinely open, 5 pending a fix.
  The cause was commit-id bounds being ordered as if they were versions. All 481
  firefox findings were also wrong: the transitional snap shim was read as a
  version, while the installed snap (162.0-1) is ahead of every fix target. Both
  are fixed in v2.3.0: the sample's class of finding is now reported as
  membership-unverified, and snap versions are read from `snap list`.
