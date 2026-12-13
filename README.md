# SISploits

Four single-file, **read-only** defensive security tools (blue / purple team). Each is a
bash wrapper around an embedded python core; **bash + python3 standard library only**, no
package installs required.

| tool | what it does | version | automated suite |
| --- | --- | --- | --- |
| [`vscan2026.sh`](README-vscan2026.md) | CVE scanner: version/config-based detection plus read-only protocol probes, with observation plugins recorded in `detections.json` | v2.4.1 | `bash tests/run_tests.sh` — 17 checks + 55 unit tests |
| [`cfgscan2026.sh`](README-cfgscan2026.md) | configuration and best-practices scanner, including default-credential checks behind a hard gate | v2.0.0 | `bash tests/run_tests_cfg.sh` — 15 checks |
| [`netmap2026.sh`](README-netmap2026.md) | network discovery and service mapping: kernel tables, passive frames, protocol queries, cross-checked against `nmap` | v1.1.0 | `bash tests/run_tests_net.sh` — 31 checks |
| [`orchestrate2026.sh`](README-orchestrate2026.md) | runs the three as a pipeline and writes one combined assessment report | v1.2.3 | `bash tests/run_tests_orch.sh` — 72 checks |

All four suites last passed on the development host: vscan 17 checks + 55 unit tests on
2026-12-13, netmap 31 checks on 2026-12-13, and the orchestrator 72 checks and cfgscan 15
checks on 2026-12-12 (both re-ran green on 2026-12-13). Run-to-run totals move with the cache and with live network state, so the
numbers quoted in the docs name the run they came from.

## Read-only posture and gates

- Nothing writes to a target, logs in, or changes device state, except the login modules,
  which are gated.
- Anything beyond a banner read is behind the `--aggressive` gate: it needs typed `APPROVE`
  or `--auto-approve`, the catalog of gated actions is printed every time the gate is used,
  and the report shows what was gated and what actually ran. A refused gate records that it
  was refused.
- `--dry-run` prints the plan and sends nothing. `--version` prints `<tool> v<VERSION>`.
- Raw-socket work (ARP requests, passive capture, TCP-option fingerprinting, IPv6 RA, the
  DHCP client port) needs root; without root the tool says so in the report instead of
  guessing.

## Exit codes

`0` no HIGH or CRITICAL finding; `1` at least one HIGH or CRITICAL; `2` error or refused
input (missing hosts file, bad port spec, unknown gated id, out-of-scope subnet). The
orchestrator records a refused gate as `declined` and continues.

## Requirements

bash, python3 (tested on 3.14.4). Optional: `nmap` (cross-check and deeper fingerprinting),
`ssh`, `sshpass` (SSH password via `VSCAN_SSH_PASS`, kept out of the process list), `dig`,
`snap`. Root only for the raw-socket features listed above.

## Quick start

```bash
./vscan2026.sh --update-inc              # fetch/refresh the CVE cache, then scan this host
./cfgscan2026.sh                         # scan this host's configuration
sudo ./netmap2026.sh --ping --dns --tls  # map the local subnet
./orchestrate2026.sh --no-tui            # full pipeline, plain progress
./orchestrate2026.sh --dry-run           # print the plan, run nothing
```

Documentation ranges (`198.51.110.0/24`, `192.0.2.0/24`) are used in examples; run the tools
against your own network.

## Data files

- `detections.json` — the centralized data file: curated checks, the 47 observation plugins,
  and the `manual_verification` record. Every `observed` value in it was produced by running
  the observation on the machine that generated it; entries a run adds are written
  `verified: false`. `--update-cve-data` writes observations there, `--no-plugins` skips the
  plugin layer, and `--dry-run --update-cve-data` shows what would be written.
- `vscan2026_data/` — the cache folder next to the script (`cve_cache.json`,
  `distro_status.json`, `kev.json`, `tracker_status.json`). The tool builds it; `cve_cache.json`
  is ~230 MB, so it is not committed. Override the location with `VSCAN_CACHE_DIR`.

Scan output (reports, CSVs, hosts files, per-run logs) goes to each tool's own output
directory and is not committed: `./assess_out` for the orchestrator, `./netmap_out` for
netmap, `.` for vscan unless `--report` names another directory.

## The honesty rule the suites enforce

Counts name the evidence behind them. A service name requires an answer; a kernel ARP entry
counts as a device only when the kernel has an answer for it; a plugin records an observation,
never a verdict it cannot support; a false positive is corrected in the report rather than
reported; and every documented flag is read by the code (an accepted-but-unused flag fails the
suite). The tool's own address is labelled as its own, not counted as a neighbour.

`DeveloperNotes.txt` is the maintainer's notes: conventions, the corrections each suite
records, and what is still unverified.

## License

MIT — see `LICENSE`. Use it, modify it, use it commercially. The copyright notice must
stay with the software, so a copy or a modified version cannot be presented as someone
else's original work.
