# NOTES.md — vscan2026 design notes (living document)

Purpose: capture *why* things are built the way they are, so future
maintainers (or future-me with fresh context) can reason about the code
without reverse-engineering it. Update this file whenever behavior changes.

---

## 1. Bundle layout

- `vscan2026.sh` is ONE file: a bash wrapper plus the Python 3 core embedded
  as a quoted heredoc.
- The wrapper does NOT run python via `python3 - <<EOF` (that consumes stdin,
  which broke `input()` in TUI mode — v1 bug). Instead it extracts the
  heredoc to a `mktemp` file, traps cleanup, and runs `python3 "$TMP" "$@"`,
  leaving real stdin available.
- Consequence for editing: the python body must never contain a line that is
  exactly `VSCAN_PY_BUNDLE_2026` (the heredoc delimiter).
- `tests/run_tests.sh` extracts the same body to `tests/vscan_core.py` so
  unit tests can import the core directly.

## 2. CVE cache model (v2 / v2.1)

v1 fetched feeds at scan time and hard-filtered to 2026. v2 changed both;
v2.1 changed *where* the cache lives:

- **Cache location: a folder next to the script.** Since v2.2.0 the cache is
  `vscan2026_data/` in the script's own folder (`cve_cache.json`,
  `kev.json`, `distro_status.json`, `tracker_status.json` — the user's
  portability rule: same folder while it's ≤2 files, a folder once it
  grows). The bash wrapper resolves its own directory (`readlink -f "$0"`
  → `VSCAN_SCRIPT_DIR`); Python derives `CACHE_DIR` from it, falling back
  to cwd. `VSCAN_CACHE_DIR=/some/dir` overrides everything — and when it
  is set, the legacy fallbacks are deliberately disabled ("this exact dir
  only"), which the `--update-inc`-without-cache test relies on.
- Migration: on first run, caches from older versions (v1 home-dir
  `~/.cache/vscan2026/`, v2.1 files beside the script) are auto-migrated
  into `vscan2026_data/` and the redundant originals are DELETED (the CVE
  cache alone is ~230 MB). `load_cve_cache()` / `load_kev_cache()` /
  `_drop_stale_legacy()` handle this.
- The script never auto-updates. It only *reads* the cache.

- **The script never auto-updates.** It only *reads* the cache. Data lives in
  a separate file: `~/.cache/vscan2026/cve_cache.json` (records + meta) and
  `kev.json`. `VSCAN_CACHE_DIR` overrides the directory (used by tests).
- `--update` = full (re)fetch (all years, or `--since YEAR`), then exit.
  `--update-inc` = differential: queries NVD with `pubStartDate` (new CVEs)
  AND `lastModStartDate` (changed CVEs: score/CPE corrections) since the
  last pull, with a 2-day overlap, merges by CVE ID, then exits.
- Why both queries: publication-only would miss NVD/CNA *corrections* to old
  records — which is exactly where version ranges get fixed. This is also
  how the cache legitimately gains pre-2026 coverage (differential pulled a
  2008 record during testing).
- Meta stored per cache file: `format`, `mode`, `fetched` (ISO timestamp),
  `count`, `coverage_from`/`coverage_to` (computed from record publish dates
  — data-driven, not from query params).
- Freshness is surfaced three ways: `--cache-info`, the log line at scan
  start, and a line inside the HTML report. `CACHE_WARN_AGE_DAYS = 14`
  triggers a STALE warning suggesting `--update-inc`.
- Legacy `nvd_2026.json` is auto-migrated on first load.
- NVD API 2.0 specifics learned the hard way:
  - the `+` in date params must be `%2B` (raw `+` → 404 "Invalid parameter");
  - date ranges must be ≤ ~120 days → `_date_windows()` chunks at 100 days;
  - unauthenticated = 5 req/30s → 6.5s sleep between pages; `NVD_API_KEY`
  env var removes the sleep;
  - KEV feed URL is
    `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
    (NOT `kev.json` — that 404s); CISA sometimes 403s non-browser UAs, so
    fetch failures degrade to cache gracefully.

## 3. Matching logic v2 — the false-positive story

v1 matched "normalized product name + version in range". Testing found
CVE-2026-102489 (Zammad RCE) reported against linux_kernel + docker with the
kernel version as "proof". The cached record explains it:

```
a:zammad:zammad        [6.3.0, 6.5.4]   <- the real advisory (bounded)
a:docker:docker        version '-'      <- CNA 'dependency context' CPEs,
o:linux:linux_kernel   version '-'      <-  wildcard, NO bounds
```

v1 treated "no bounds" as "any version matches", so any installed docker or
kernel "matched". Rules now enforced in `match_findings()`:

1. **Record-level bounded preference**: if the advisory pins ANY product's
   version, wildcard/unbounded entries are ignored *entirely*. (Per-product
   preference was not enough — it still matched kernel/docker as
   "unbounded-only" records; the record-level rule kills that class.)
2. **Wildcard-only records degrade to POTENTIAL** ("advisory does not pin
   versions - verify manually"), never CONFIRMED/VERIFIED.
3. **Kernel gating**: `linux_kernel` matches require CPE vendor `linux`
   (plus the item must carry a version; versionless items never match).
4. **Distro-vendor gating**: a CPE whose vendor is a distro packager
   (debian, canonical, redhat, suse, alpine, oracle, rocky, almalinux,
   fedora, kali, arch, openwrt) only applies when the host actually runs
   that distro (host ID from `/etc/os-release` `ID=`, collected locally AND
   via SSH). Unknown host OS → allowed (confidence unchanged).
5. **Concrete version prefix is boundary-aware**: `9.6` matches `9.6p1` and
   `9.6.1` but not `9.65` (next char must be a separator/letter).
6. Every finding stores `match_reason` (e.g. `zammad:zammad [6.3.0, 6.5.4);
   installed 6.4.2 (dpkg)`) so any future FP can be diagnosed from the
   report/JSON alone.
7. OS-level CPEs (`o:<distro>:<distro>_linux`) stay in their own pathway:
   POTENTIAL-only, filtered to CVSS ≥ 7 or KEV, to avoid flooding reports
   with distro-wide advisories that may already be backported.

Result measured on this host: v1 produced 9,549 findings (min-cvss 0) with
the Zammad FP present; v2 produces 3,640 at min-cvss 7 with the FP gone and
wildcard-only "findings" dropping from 825 to 3 (the 3 remaining are records
that genuinely pin nothing).

### Confidence semantics (do not change lightly)

- `verified` = a live service fingerprint showed the vulnerable version.
- `confirmed` = installed package/kernel version inside a *bounded* advisory
  range. Caveat always shown: vendor backports can fix without version bump.
- `potential` = OS-CPE only, or wildcard-only advisory, or (indirect) — needs
  human confirmation.

### Version comparison quirks

- `p<N>` suffixes sort GREATER (OpenSSH 9.6p1 > 9.6); `rc/alpha/beta` sort
  LESSER. This was a real bug found by the unit tests (vcmp("9.6p1","9.6")
  was -1).
- Ubuntu kernels like `7.0.0-44-generic` compare as "7.0.0 patch 44" — fine
  for NVD ranges, but Ubuntu ABI backporting means "version in range" ≠
  "exploitable"; the report says so per finding.
- Kernel advisories often pin a git commit id as a bound. A commit id has no
  order against a released version, so membership is **not computable**
  (`version_in_range()` returns `None`): the finding is labelled
  `membership: unverified` and the mitigation text says "a build containing
  upstream fix commit <hash>", never "upgrade to <hash>".
- Epochs: dpkg comparisons honour the epoch (`dpkg_cmp`); upstream advisory
  ranges compare the upstream part only, because the epoch is packaging
  metadata (`1:1.3.1` is the same upstream version as `1.3.1`).
- A string that is not a version is not ordered: `1:1snap1-0ubuntu9.1` (the
  transitional snap shim) is skipped, and the snap's own version from
  `snap list` is used instead.

## 4. Report design

- Single self-contained HTML (inline CSS/JS, no CDN). Tabs: Findings,
  Mitigation plan, Services, EOL/lifecycle, Methodology.
- Every finding row has a `<details>` "How to fix" dropdown with concrete
  steps (KEV required action + due date, "update X to <fixed> or later",
  advisory link, generic exposure-reduction guidance). Cheap even at 3.6k
  rows (report ~4 MB).
- **Mitigation plan tab**: groups findings by the concrete action that
  resolves them — key = ("upgrade", product) when the advisory pins a fix
  version, ("kev-action", text) for KEV actions without a version pin,
  ("manual-review", product) otherwise. Groups are ranked by
  `Σ score × confidence_weight (+5 per KEV)` (verified 1.0, confirmed 0.85,
  potential 0.35) — i.e. "how much pain one action removes". The JSON report
  includes the same plan for automation.

## 5. Testing

- `tests/run_tests.sh` = the entry point (11 checks). It extracts the
  embedded core, compiles it, runs `tests/test_core.py` (37 unit tests:
  version math incl. p1-suffix regression, commit-hash bounds reported as
  undeterminable, epoch semantics (`dpkg_cmp`), snap shim vs snap version,
  `snap list` parsing, all matching gates, mitigation grouping, cache meta,
  CPE update-folding, USN is_source parsing, kernel flavor mapping, dpkg
  resolution, ESM detection, tracker-cache roundtrip), then integration tests
  with a **synthetic cache**
  (`VSCAN_CACHE_DIR` temp dir) containing a copy of the real Zammad record
  shape, a wildcard-only record, a non-installed product, a KEV record
  (to assert P0/exit-code-1), and a commit-hash-bounded kernel record (to
  assert membership is reported as unverified and the JSON carries the
  membership line). Also: probe fingerprint against a real local
  `python3 -m http.server`, `--cache-info`, the no-cache `--update-inc` guard
  (exit 2), the cache-in-`vscan2026_data/` portability check, and a piped-input
  TUI smoke.
- Exit codes: 0 = no P0/P1 findings, 1 = P0/P1 present (cron-friendly), 2 =
  error/guard.
- Live-data sanity runs done manually during development: full 2026 fetch,
  differential update (+281 new / 7,679 refreshed in test), legacy
  migration, real-cache scans before/after the matching fix.

## 6. Versioning & archiving

- Every time a new version is created, the previous one is archived to
  `versions/vscan2026-v<old>-<date>.tar.gz` (script + README snapshot), kept outside the
  published repository.
  v1.0.0 archived as `versions/vscan2026-v1.0.0-20261202.tar.gz` before the
  v2 changes were applied.
- Version bumps so far: 1.0.0 → 2.0.0 (cache format change + matching
  rework justify the major bump; cache format has `format: 2` marker).

## 7. Distro-accurate verification (v2.2.0) — the kernel-FP story

v2.1 still produced 3,177 kernel "findings" on a fully-patched Nov-2026
Ubuntu (7.0.0-44-generic / dpkg 7.0.0-44.44), including 2,509 P0/P1. Root
causes, diagnosed one by one:

1. **CPE `update` field ignored** — `linux_kernel:7.0:rc1` was compared as
   concrete "7.0" and prefix-matched the released `7.0.0-44-generic`
   (the CVE-2026-31431 mechanism). Fix: `parse_cpe()` folds the update
   field into the version (`7.0rc1`), which can no longer prefix-match
   `7.0.0`. Plus: distro kernel strings match upstream ranges only on the
   *base* version (`kernel_base_version()`), and a base-version match
   degrades CONFIRMED → POTENTIAL (ABI builds carry backported fixes).
2. **USN flavor pollution** — the first USN fetch collapsed *every* `linux*`
   package name (including `linux-aws`, `linux-gcp` binaries) into a single
   "linux" bucket, so a cloud-flavor fix `7.0.0-1008.8` masqueraded as the
   generic fix and made the generic kernel look unpatched (257 kernel P1s).
   Fix: `parse_usn_notice()` keeps ONLY `is_source` entries, keyed by their
   exact source name; the generic kernel resolves against source `linux`
   only, flavor-aware via `kernel_flavor_source()` (uname suffix →
   linux-aws / linux-gcp / ...).
3. **USN cannot say "not-affected"** — verified live:
   - CVE-2026-123158 (openssh, KEV): Ubuntu tracker says `not-affected`;
     USN has no fix → the KEV finding became P0 from `ssh -V` alone.
   - CVE-2026-111497 (nodejs/Brotli, KEV): tracker says the *distro* build
     is not-affected ("uses system brotli") — but the host's node is an
     upstream install, so upstream range semantics legitimately apply.
   - CVE-2026-30754 (ffmpeg): tracker says `not-affected`, but USN only
     ships an ESM fix (`+esm5`), which made the gate report "vulnerable".
   Fixes:
   - **cmdline→dpkg resolution**: for distro-managed products found via
     `cmdline` (curl, openssh, docker engine...), if the distro package is
     installed, the running binary IS the distro build → the gate uses the
     dpkg version (`_dpkg_version_for()`), and the finding is marked
     `distro_resolved`. Products with NO distro package (nodejs, pillow
     via pip) keep upstream semantics — correct for upstream installs.
   - **ESM-only fixes downgrade to POTENTIAL** with an explicit note (the
     OSS package either isn't affected or the fix needs Ubuntu Pro).
   - **Targeted tracker verification** (`verify_with_tracker`): the ≤40
     highest-priority CONFIRMED distro-evidence findings are checked against
     the per-CVE Ubuntu tracker (`packages[].statuses` per release), cached
     in `vscan2026_data/tracker_status.json`. `not-affected`/`DNE`/`dormant`
     → dropped; `released <V>` → dropped if installed ≥ V else confirmed
     with fix V; `needed`/`deferred`/`needs-triage` → keep. Kernel fetches
     are capped at 12 (per-CVE JSONs are ~1.3 MB).
4. **pip name collisions** — pip `docker` is the python docker *SDK*, not
   docker engine; it was matched against engine ranges (docker 7.1.0 < 29.8.2
   = "vulnerable engine"). Fix: `PIP_NAME_REWRITE` renames it `docker-py`.
5. **OS-level CPE findings skipped verification** — a record's
   `canonical:ubuntu_linux` CPE produced a POTENTIAL platform finding that
   bypassed the USN/tracker passes (srcs `osrelease` is not a package
   source). The user spotted this on CVE-2026-31431 (CopyFail): tracker says
   `linux` resolute `not-affected` (and a resolute USN fix `7.0.0-1` exists,
   far below the installed `7.0.0-44.44`), yet the platform finding lingered.
   Fix: OS-CPE findings are verified through the OS kernel's authoritative
   fix state (`kernel_flavor_source` + USN, then tracker). `not-affected`
   or released-fix-≤-installed drops the platform claim; a vulnerable
   kernel keeps it POTENTIAL (an OS CPE alone never confirms an install);
   CVEs the Ubuntu tracker doesn't list at all (404) stay potential.

Measured effect on this host (fully patched Dec 2026, resolute,
7.0.0-44.44 kernel, all apt packages current):

| stage | findings | P0 | P1 | kernel P0/P1 |
|---|---|---|---|---|
| v2.1 (version-only) | 4,288 | 2 | 363 | 257 P1 confirmed (bogus) |
| v2.2 draft (USN, flavors merged) | 4,288 | 2 | 363 | — (FP mechanism intact) |
| v2.2 final (is_source USN + tracker + dpkg resolve) | 4,251 | 1 | 63 | **0** |

- USN pass drops ~4,294 findings as patched; tracker pass drops the rest of
  the unfixable ones (openssh KEV marked not-affected, pillow "Windows-only").
- The single remaining P0 (CVE-2026-111497, Node2Shell) is REAL: the host's
  node is an upstream install at 24.15.0 < 24.22.1, KEV-listed RCE, verified
  against nodejs.org release data and CISA KEV. The distro "uses system
  brotli" exemption does not apply to an upstream binary.
- All 63 P1 CONFIRMED findings were fact-checked 1:1 against the Ubuntu
  tracker + PyPI: they are pip/cmdline **upstream installs** whose upstream
  fix versions exist (pillow 13.0.0, pyjwt 2.15.1, urllib3 2.8.0,
  cryptography 51.0.1, pip 26.3, click 8.5.1, httplib2 0.32.1,
  jaraco-context 6.1.2) — Ubuntu backports fixes into the SAME upstream
  version (`12.1.1-2ubuntu1.x`), so distro patch state does NOT exonerate
  the pip copy. This is the correct conservative verdict.
- Kernel: 3,176 findings, ALL potential, ZERO P0/P1. Structural: kernel CVEs
  fixed upstream before the 7.0.0 series never get a resolute USN (tracker
  says not-affected) and per-CVE tracker fetches (1.3 MB each) are not
  viable at that scale — so they stay potential, honestly labeled.

### 7b. Re-check on 2026-12-11 (v2.3.0) — what the patch layer could not actually decide

A random sample of 40 kernel findings from the same host was compared against
the Ubuntu tracker for this host's release (`packages[].statuses`, release
`resolute`, source `linux`):

| tracker verdict for the running kernel | count | meaning |
|---|---|---|
| `released` (fix ≤ installed 7.0.0-48.48) | 16 | reported vulnerable, actually patched |
| `not-affected` | 8 | reported vulnerable, distro not affected |
| `needed` | 11 | genuinely open |
| `pending` | 5 | affected, fix planned (7.0.0-56.56) |

24 of 40 were not valid as reported. The cause is not stale data — it is that
**a git commit id cannot be ordered against a released version**: the membership
test compared `7.0.0` with `3b3009ea...` as if the hash were a version, so the
answer depended on the hash's leading digits (1,978 entries "matched" by luck,
1,615 were silently dropped — the layer was both over- and under-reporting at
random).

Fixes in v2.3.0:

- `version_in_range()` returns `None` (undeterminable) when a bound is a commit
  id, or when the installed string is not a version; callers must not present
  `None` as a match. Such findings stay POTENTIAL with `membership:
  "unverified"` and a reason that names why.
- `resolve_cached_tracker_verdicts()` settles those findings from the tracker
  cache when an authoritative status for this host's release is already
  available — no new network calls; the rest stay stated as unverified.
- `membership_line()` states the counts in the console, the HTML header and the
  JSON (`membership_line`), and the mitigation text no longer claims an
  upgrade path from a commit id.
- **Snap inventory** (`snap list`, read-only): Ubuntu's firefox is a snap, and
  the tool only saw the transitional dpkg shim `1:1snap1-0ubuntu9.1`, which is
  packaging metadata, not a version — ordering it against Firefox fix versions
  made every firefox finding look vulnerable. With the snap version (162.0-1)
  all 481 disappear. Shim entries are recorded as `snap-shim` with no version,
  so no claim is made when `snap` is unavailable.
- **Epoch semantics**: `vcmp` treated `1:` as an ordinary version segment, so a
  distro comparison `1:1.3.1` vs `1.3.1` said "older". `dpkg_cmp()` now honours
  epochs (missing epoch = 0) for USN/tracker fix comparisons, while CPE ranges
  compare the upstream part only (the epoch is packaging metadata). Measured on
  this host no decision changed — no epoch-mismatched USN comparison exists —
  but the logic is now correct rather than accidentally right.

After the fix, on the same host and cache: firefox 481 → 0; kernel 3,176 →
4,791 reported (3,617 membership-unverified + 1,174 computable), total 4,247 →
5,397. The increase is the honest consequence of no longer deciding by luck:
the hash-bounded findings all surface as *claims that cannot be checked from
the version*, which is what they are. P0/P1 did not change (1 P0, 62 P1): every
error found here sits in the POTENTIAL layer, which is exactly why the layer
must say what it can and cannot decide.

Bulk authoritative status is not available cheaply: `ubuntu.com/security/cves.json`
rejects a `release` filter (HTTP 422) and the endpoint timed out during testing,
so per-CVE pages (1.3 MB) remain the only source — hence the 12-fetch kernel cap.



## 7c. Observation plugins (v2.4.0) — the data file decides, the scanner does not guess

The plugin layer exists so that a speculative finding carries the evidence that could
settle it, or the step a human must take. `detections.json` is format 2: `checks`,
`plugins`, `manual_verification`. Every `observed` value in the catalog was produced by
running the observation on this machine at generation time; a plugin that cannot decide
records the manual step instead of guessing. New entries created by a run are written as
`verified: false`.

Design rules that must not drift:

- **A verdict names what the observation can support.** `settled` is only used when the
  plugin's kind is the authority for the claim (`settles_membership` true). A fact that
  does not decide the fix is `qualifies`; a version identity is `match`/`mismatch`, never
  `settled`; an unordered bound is `cannot-decide`, never a match. On the measured run the
  authority bucket is 0 and the fact bucket is 98 — that is the honest shape of this layer.
- **A plugin may cover a product more than once** (`plugins_for()` returns all matches)
  because the observations answer different questions; the catch-all `product: "*"` fills
  gaps.
- **`attack_path` plugins are scoped per-CVE.** The kernel plugin is scoped to
  `CVE-2026-31431` and reports `cannot-decide` for the other 4,791 kernel findings, so it
  cannot claim a code path for a CVE the catalog has no data for.
- **Plugins observe local state only.** `plugin_host_is_local()` + `LOCAL_HOST_LABELS` mean a
  remote finding is recorded as cannot-decide for `version_identity`, `attack_path` and
  `runtime_source`. Observations are memoized per scan, not per finding.
- **Packaging decoration is not a version difference.** `_upstream_part()` strips the epoch,
  the `+dfsg`/`~dfsg`/`+orig` decoration and the distro suffix; `_plugin_version_match()`
  decides equality by version order, so screen `4.09.01` equals `4.9.1` and ghostscript
  `10.06.0` equals `10.06.0~dfsg`.
- **A program that names itself a different product cannot be attributed to the recorded
  package.** On this host `sudo` is `sudo-rs 0.2.13`, `ca-certificates` has no program of its
  own (openssl answers), and aspell prints an Ispell compatibility banner (3.1.20) before
  stating its own version (0.60.8.2). Those are `different-program`.
- **A mismatch is recorded when the binary and the package really differ**, with the owning
  package named: `/usr/bin/coreutils` is owned by `rust-coreutils` (0.10.0) while the
  `coreutils` package is 9.5; `/usr/bin/python3` is `python3.14` from `python3.14-minimal`
  (3.14.4) while the recorded version is the `python3` package (3.14.3-0ubuntu2).
- Plugin paths resolve relative to the directory `detections.json` lives in, so the catalog
  and its data files stay together when the cache moves with `VSCAN_CACHE_DIR`.

Measured run (2026-12-12, this host; the numbers are recorded in `detections.json` under
`manual_verification.coverage.measured_run_2026_12_12`): 47 plugins,
15,136 observations applied to 5,417 findings — settled by an authority 0, qualifies 98,
version identity 427 (34 mismatches across 2 products, 2 different-program), attack path 0,
bounds orderable 1,174, cannot-decide 13,435, remote 0, medium-and-above carrying the manual
step 8,320. Membership in the same run: computed 1,785, unverified 3,632; confidence confirmed 118,
potential 5,299; P0 1, P1 62.

## 7d. Release guard (v2.4.1) — one release's rows are not authority for another host

`distro_status.json` holds fix rows for one release (`release`), and the tracker cache is keyed
per release. Before v2.4.1 the USN pass, the tracker pass, the cached-tracker pass and the
`tracker_status` plugins all read the cached release for every host, so a host running another
codename was judged by rows that do not describe it: a fix version published for release A was
taken as proof that a host on release B is patched, and a `not-affected` status recorded for
release A was taken as a verdict for release B.

`authority_release(inv, cache_release)` decides the release per host from that host's own
inventory (the `os-codename` item, read from `VERSION_CODENAME`):

- **Mismatch is stated, not applied.** The finding is not confirmed or dropped from the cached
  rows; it stays POTENTIAL (a live service fingerprint still stands), carries `distro_release`,
  and its evidence names both releases and the step a human must take.
- **Tracker verdicts are read for the host's release**, and each verdict names the release it
  came from. The prefetch is keyed by (CVE, release), so no verdict is read from another
  release's rows.
- **Cached tracker rows are not carried across releases.** A finding is settled only where the
  cache holds rows for the release that host reports; a `tracker_status` plugin whose recorded
  release is not the host's reports `cannot-decide`.
- **A host with no codename is an assumption**, and the tool says so instead of deciding silently.

Measured on 2026-12-13 (this host, recorded in `detections.json` under
`manual_verification.distro_release_guard_2026_12_13`): with the cache pointed at a fixture
release that is not this host's, 4,395 findings were guarded by the USN pass (4,388 remain, all
potential, 0 confirmed or dropped from the cached rows), 8 tracker verdicts were read for this
host's own release (6 dropped from it), and 2,562 findings were guarded in the cached-tracker
pass with 0 settled. Re-running with the cache release set to this host's codename fires no
guard and reproduces the 2026-12-12 numbers exactly (5,417 findings, confirmed 118 /
potential 5,299, membership 1,785 computed / 3,632 unverified, plugin verdicts unchanged), so
the guard changed nothing on this host — it only refuses to borrow authority across releases.
Suite: 17 checks, 55 unit tests, all passing.

## 8. Fact-check protocol (v2.2.0)

For every P0/P1 CONFIRMED finding and the top mitigation groups, the
authoritative cross-check is:

- Ubuntu tracker: `https://ubuntu.com/security/cves/<CVE>.json` →
  `packages[].statuses[]` (`release_codename`, `status`, `description`).
  Statuses: `released <ver>` (fix shipped), `not-affected`, `needed`,
  `deferred`, `needs-triage`, `DNE`.
- USN notices endpoint (bulk, cached in `distro_status.json`) for
  "fixed in version X" per source package.
- NVD records in the CVE cache for upstream version ranges.
- The host's dpkg state (`dpkg-query`) for installed versions.

Verdicts are recorded in the finding evidence, so a future run can audit
them offline. Known accepted noise: pip-installed packages follow upstream
fix versions (distro backports don't apply to pip installs — pillow stays
CONFIRMED even though `python3-pillow` is patched, because the pip copy is
upstream 12.1.1).

A second pass on 2026-12-11 (see §7b) sampled 40 kernel findings against the
tracker for this host's release and found the membership test itself wrong, not
the data: 24 of 40 could not be valid as reported. That is why the tool now
states what it cannot decide instead of deciding by luck — a verdict it cannot
reach from authoritative data must be labelled unverified.

## 9. Known gaps / future ideas

- **Firefox/snap**: resolved in v2.3.0 — `snap list` (read-only) gives the snap's
  own version, and the transitional shim (`1:1snap1-0ubuntu9.1`) is recorded
  without a version so it cannot produce a range claim. Still open: the mitigation
  text should name the snap action (`sudo snap refresh firefox`) for snap sources.
- Kernel potential noise (~3,176) could be reduced with a bulk "not-affected"
  source (the Debian tracker JSON or an Ubuntu bulk endpoint) — deferred.
- SSH-authenticated remote scan is implemented but untested against a real
  server (no test credentials here) — needs a lab run.
- Windows: remote detection only (ports/fingerprints); deep Windows checking
  requires a credentialed scan — not built.
- EPSS scores are not fetched (would add exploit-likelihood ranking; ~bulk
  API supports 100 CVEs/request — pagination needed).
- `nmap` integration was dropped from v2 docs: probes proved sufficient and
  it keeps the dependency list empty.
- Cache file for all-years data is large (~110k records ≈ 100+ MB JSON);
  load time is seconds, memory ~1-2 GB. If that becomes a problem: switch
  to SQLite or pre-filter records at save time (e.g. drop records with no
  CPE/affected data at all).
- Inventory "vendor" per package is not collected (dpkg Maintainer would be
  misleading vs CPE vendor); distro gating uses host OS identity instead.

## 10. Sibling tools (family plan)

The user's plan is three independent-but-composable tools; full context for
future maintainers lives in **`DeveloperNotes.txt`** (read it first when
picking this project up cold):

1. `vscan2026.sh` — CVE scanner (this file's subject).
2. `cfgscan2026.sh` (v2.0.0, 2026-12-10) — configuration & best-practices
   scanner: default credentials (HARD-GATED behind `--credential-check` +
   typed APPROVE with a printed danger disclosure), anonymous/misconfigured
   services (read-only probes), web/TLS hygiene, exposure sweep, file/SSH/
   sudo/kernel hardening checks, mount options, boot integrity, logging/audit,
   service hygiene, firewall, containers, patch automation, account/group
   integrity. Remote mode: `--hosts FILE` (one IP per line, optional per-line
   ports) + `--ports` restriction. Exit codes 0/1/2 by severity.
   Smoke suite: `bash tests/run_tests_cfg.sh` (11 groups, including the
   aggressive gate and an aggressive run against a controlled server).
   **Aggressive mode** is the second gate: opt-in (`--aggressive`,
   `--aggressive-only <ids>`, `--list-aggressive`) and covers checks that are
   still read-only but can affect operations (extra traffic, distinctive
   signatures, app exception paths, mail logs, blocklists). It prints the
   catalog with the impact of each check, records what actually executed, and
   shows that audit trail in JSON/HTML. Logins (anonymous FTP/MQTT) remain
   under the credential gate and count against its budgets.
   Its false-positive rules (vendor-expected group read, public certificates,
   Debian-default login records, vendor-default sudo group, transitional
   packages, accepted `suid_dumpable` values, per-host header aggregation) are
   listed in `DeveloperNotes.txt` and must be preserved.
3. (future) `netmap` — nmap-based discovery/mapper; should emit a targets
   file directly consumable by `cfgscan2026.sh --hosts`.

