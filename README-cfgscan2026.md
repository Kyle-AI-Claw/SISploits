# cfgscan2026 — configuration & best-practices scanner (read-only)

The second tool in the SISploits family (see `DeveloperNotes.txt`):

1. `vscan2026.sh` — CVE vulnerability scanner
2. `cfgscan2026.sh` — **this**: non-CVE configuration checks, default
   credentials, anonymous/misconfigured services, weak TLS, exposure
3. (future) network discovery/mapper

## Quick start

```bash
./cfgscan2026.sh                          # scan this host
./cfgscan2026.sh --report r.html          # + HTML report
./cfgscan2026.sh --json-out o.json        # + machine-readable output
sudo ./cfgscan2026.sh                     # full coverage (reads shadow/sudoers)
```

Exit codes: **0** = no HIGH/CRITICAL findings, **1** = HIGH/CRITICAL found,
**2** = error.

## Remote scanning

```bash
./cfgscan2026.sh --hosts targets.txt
./cfgscan2026.sh --hosts targets.txt --ports 22,80,443,8000-8100
```

`targets.txt` format (one per line, `#` comments):

```
10.0.0.5          # default probe ports
10.0.0.5:22       # one port
10.0.0.5,22,80    # a port list
```

Remote mode runs the network-applicable checks only (web/TLS config,
anonymous services, exposure sweep, credentials) and tells you in the report
which local-only checks (file permissions, sudoers, sshd config, kernel
hardening) were skipped.

## What it checks

- accounts & authentication (empty passwords, UID-0 clones, no lockout,
  password policy: pwquality/PAM `nullok`/faillock/login.defs ageing, UMASK,
  cron allow/deny, account-vs-shadow/group integrity, shell history perms)
- SSH server config (`PermitRootLogin`, empty passwords, key file perms,
  crypto policy: weak ciphers/MACs/KEX/host-key algorithms, idle timeout,
  banner, allowlists, host-key permissions)
- sudoers hygiene (NOPASSWD, wildcards, `env_keep`, `use_pty`, `visudo -c`)
- filesystem (world-writable `/etc` entries, unusual SUID/SGID against the
  expected set, home directory modes, secret/key file perms, sticky bit)
- mount options (`noexec`/`nosuid`/`ro` where expected, separate-partition
  baseline)
- kernel/OS hardening (sysctl baseline, AppArmor/SELinux state, module
  blacklist coverage, lockdown, kernel build options, `mitigations=off`,
  per-CPU vulnerability status, bootloader password, Secure Boot,
  emergency/rescue mode)
- logging & audit (auditd rules and coverage, journald, forwarding, log file
  perms, logrotate, FIM/AIDE, fail2ban, time sync), service hygiene (needless
  services, failed units, legacy protocols, daemons running as root)
- firewall (ufw/nftables/iptables/firewalld default policy, broad ACCEPT rules)
- listening services & exposure (plaintext admin protocols on 0.0.0.0)
- web/TLS config (security headers, directory listing, legacy TLS,
  self-signed/expired/weak certs)
- anonymous services (READ-ONLY probes: Redis, memcached, MongoDB,
  Elasticsearch, CouchDB, Docker API on 2375, kubelet/apiserver, Postgres
  trust-auth, VNC without password, SNMP `public`, DNS recursion/AXFR, NTP mode
  6, LDAP anonymous, rpcbind/NFS exports, SMB null session, X11, rsync module
  list, MQTT anonymous, MS SQL prelogin — the network-impactful ones are
  aggressive-gated)
- containers (CIS Docker baseline, kubelet, kubectl, PKI permissions)
- patch automation (unattended-upgrades flags/timer, dnf-automatic)
- unauthenticated web exposure sweep (curated paths: `/.env`, `/.git`,
  `/actuator/env`, `/manager/html`, backups, phpinfo, pprof, metrics;
  an extended framework/admin path set runs only in aggressive mode)

## Default credentials — READ THIS

**Credential checking NEVER runs by default.** It requires BOTH:

1. the `--credential-check` flag, AND
2. typed interactive approval (`APPROVE`) after the script prints a full
   danger disclosure, OR `--auto-approve` for scripted runs (the danger is
   still disclosed in the report).

The dangers, plainly: **account lockouts** (failed attempts lock accounts;
`root` is excluded on remote hosts unless `--include-root`), **audit-log
flooding and IDS/EDR alarms**, occasional **service disruption** on fragile
devices, and **policy/legal** issues if you are not authorized. Only run it
where you are authorized.

The module is a fixed detection list, NOT a brute-forcer: no mutation, no
lockout bypass, sequential attempts, capped (8 per service / 40 total by
default, `--max-attempts` / `--max-attempts-total` / `--delay` to adjust).

It covers vendor defaults (Grafana `admin/admin`, RabbitMQ `guest/guest`,
Dell iDRAC `root/calvin`, Ubiquiti `ubnt/ubnt`, HikVision `admin/12345`,
Canon `7654321`, SAP DDIC, ESXi, Synology/QNAP, pfSense/OPNsense, cloud-image
temp users, and more) plus ~140 common defaults and "configuration phase"
temporary passwords (`changeme`, `temp`, `welcome1`, `Admin@123`,
`P@ssw0rd`...). Vendor-matched services get vendor pairs first.

## Aggressive mode (opt-in)

Some read-only checks can still **affect operations**: they send non-GET
requests, distinctive packets, or enough volume to trip a WAF, IDS, rate
limiter, mail log, or application exception path. Those are gated behind
`--aggressive`, which prints the full catalog with the operational impact of
each check before it runs anything.

```bash
./cfgscan2026.sh --list-aggressive                 # catalog + impact notes, no scan
./cfgscan2026.sh --aggressive                      # all aggressive checks
./cfgscan2026.sh --aggressive-only smtp-relay,dns-axfr   # subset (recommended)
```

Nothing in the catalog runs without the flag, and nothing in it changes state:
it is still read-only. Login attempts (including anonymous FTP and MQTT) stay
behind the separate `--credential-check` gate and count against the attempt
budgets. The report shows which aggressive checks actually executed, so the
audit trail matches what the tool really did. Run it only where you are
authorized, and prefer `--aggressive-only` on production systems.


## Honest scope / limitations

- IDOR needs app-specific object IDs — the scanner does the basics (unauth
  endpoint sweep, directory listing, exposed files); anything app-specific is
  a manual follow-up.
- Not implemented (manual): NTLM/Digest/Kerberos auth, Oracle TNS, VNC password
  auth, SNMP SET. DNS zone transfer, SMTP relay, SMB null session, MSSQL
  instance info and TLS cipher enumeration are implemented, but only under the
  aggressive gate.
- SSH password checks need `sshpass` installed; without it the module says
  so honestly instead of pretending.
- Full file/config coverage needs root (`sudo ./cfgscan2026.sh`).
- TLS cert details need the `openssl` binary.

## Testing status

`bash tests/run_tests_cfg.sh` — 15 checks, all passing (2026-12-10):
compile + `--version`, local scan exit code, JSON/HTML structure, credential
gating (declined approval = 0 attempts), credential approval path against a
controlled Basic-auth server (default credential found = CRITICAL), remote-mode
host attribution (open vs closed port), bad-input guards (missing hosts file,
bad port spec, unknown aggressive id all exit 2), catalog printing, the
aggressive gate (no aggressive findings without `--aggressive`), the executed-check
audit trail, `--aggressive-only` scope, and a consistency test that the printed
catalog matches what the code actually gates. Test servers bind dynamically chosen
free ports so an interrupted run cannot make a later run fail for the wrong reason.

Protocol probes are validated against a controlled responder that answers each
protocol the way a *correct* permissive server would (DNS with RA set and a
multi-message AXFR stream, ONC RPC DUMP, NTP mode 6, SMB2 null, LDAP bind+search,
rsync list, SMTP RCPT, MQTT CONNACK, X11 auth reply, TDS prelogin, and a login
accepting a default credential). That is what caught the flag-bit, header-layout
and BER-encoding bugs listed in `DeveloperNotes.txt`. They are not validated
against real production services.

Findings are validated on this host (headless, root): 63 findings — 1 HIGH,
6 MEDIUM, 30 LOW, 26 INFO. Every HIGH/MEDIUM was verified by hand against the
actual file/service state, and the false-positive rules (vendor-expected group
read, public certificates, Debian-default login records, one-step-down severity
for loopback-only services, package attribution for SUID/SGID binaries) are what
keeps the output honest rather than alarmist.
