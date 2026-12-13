# netmap2026 — network discovery and mapping (read-only)

Version 1.1.0 (2026-12-12): the corrections found by cross-checking port state against
`nmap` 7.98 and by reading the kernel's own answers — a refused gate still records the
connection it was allowed to make, a probe no longer claims a service on a failed connect,
a kernel ARP entry counts as a device only when the kernel has an answer for it, and a frame
with sender protocol address 0.0.0.0 names a device by hardware address only and does not
become a host entry. The measured comparison is in the "Cross-checked against nmap" section.

The third tool in the SISploits family (see `DeveloperNotes.txt`):

1. `vscan2026.sh` — CVE vulnerability scanner
2. `cfgscan2026.sh` — configuration / best-practices scanner
3. `netmap2026.sh` — **this**: what is on the network, what it answers, and what
   it is likely to be

It does not look for vulnerabilities. It builds the picture the other two tools
need: which addresses have a device behind them, which ports answer, what the
answer looks like, and which checks the other tools should run next.

## Quick start

```bash
./netmap2026.sh                        # this interface, recon port preset
./netmap2026.sh --dry-run              # print the plan, send nothing
./netmap2026.sh --hosts targets.txt    # only the addresses in the file
sudo ./netmap2026.sh --lldp --sniff 8  # passive frame capture (needs root)
./netmap2026.sh --list-aggressive      # the gated catalogue, no scan
```

Exit codes: **0** = no HIGH/CRITICAL findings, **1** = HIGH/CRITICAL found,
**2** = error or a guard refused the run (out-of-scope target, bad input).

`--tui` opens the interactive screen; there is no `--no-tui` flag — with no terminal the
screen falls back to plain progress lines on its own, and `--quiet` suppresses them.

## What it does by default

Three tiers, and the report says which tier each observation came from.

1. **Passive / local reads** (nothing is sent): the kernel ARP table, captured
   frames (LLDP, CDP, STP BPDU, ARP), multicast announcements on mDNS and SSDP,
   IPv6 router advertisements, and the DHCP exchange when a reply is seen.
2. **Single-connection service identification** (one connection per port, one
   request at most): banner reads, a TLS handshake when `--tls` is given, a
   single DNS query, one HTTP GET, one line of text. These are not gated.
3. **Gated checks** (`--aggressive` + typed `APPROVE`, or `--auto-approve`):
   30 ids that need multiple queries, a broadcast, a negotiation, or that look
   like an attack or an amplification signature. The catalogue prints with the
   operational impact of each id before anything runs, and the report shows what
   was requested, what was approved, and what actually executed.

Nothing in the tool logs in, writes to a target, or changes state on a device.

Three things also need to be asked for, because they put frames on the wire:

- `--arp` sends ARP requests. Without it the ARP table is only read. Sending
  still needs the `arp-sweep` gate approval: approval alone does not send.
- `--lldp` reads LLDP/CDP frames passively. Transmitting an LLDP frame is a
  separate gated id (`lldp-send`) because it advertises this machine.
- `--tls` performs the certificate inventory. Without it a TLS-looking port is
  recorded as open, and the report says the handshake was not made.

## Raw sockets

Passive capture, ARP requests, TCP-option/TTL fingerprinting, the IPv6 router
advertisement read, and DHCP client port 68 need a raw socket, so they need
root. Without root the tool says plainly that those parts were not attempted;
it never guesses what they would have found. If a multicast port is held by
another process (mDNS 5353 by a resolver, DHCP 68 by the client), it tries the
capture path, and if that is unavailable it records the limitation instead of
reporting nothing found.

## Scope guard

By default the tool only touches the interface's own subnet, and only private
ranges. Docker bridges are excluded unless `--include-docker`. Anything outside
that is refused with exit 2, and `--no-scope-limit` is the only way past it —
use it only on networks you own. `--exclude` takes comma-separated address
prefixes or interface names; an excluded target is not touched, and the report
lists what was excluded. If `--exclude` names the interface given by `--iface`,
the run is refused with exit 2 rather than quietly switching to another
interface. When a hosts file is given, requests go to the addresses in that
file; an address that cannot be reached on the wire is reported as such, not
swept.

## Handoff to the other two tools

The run writes five files:

| file | what it is for |
| --- | --- |
| `netmap-report.html` | the human report: hosts with how each address was established (neighbour, this machine's own address, or answered a probe), services, findings, mitigation ranking, and a "what this run did not do" list |
| `netmap-report.json` | machine-readable: meta (counts, gates, traffic, limitations), hosts, findings, ranking |
| `netmap-services.csv` | one row per observed service, with how the address was established and which gate produced it |
| `netmap-hosts.txt` | `host, port1, port2` — the exact format `cfgscan2026.sh --hosts` reads |
| `netmap-pressure.json` | which addresses answered, what they look like, and which cfgscan check ids each one suggests |

So the chain is:

```bash
sudo ./netmap2026.sh --lldp --mdns --ssdp --tls --dns
./cfgscan2026.sh --hosts netmap_out/netmap-hosts.txt      # exact format cfgscan reads
./vscan2026.sh 198.51.110.38 --json-out v.json           # one host at a time
```

`netmap-pressure.json` is the machine-readable part of that handoff: per host it
lists what answered, what the observation suggests, the software candidates for
`vscan2026` to compare against fix data, and the `cfgscan2026` check ids worth
running on that host. The ids are checked against cfgscan's own catalogue, so a
run never suggests an id that does not exist. There is no runner that drives all
three yet — that is the fourth script, and it is not written.

## Port presets

`--preset recon` (default), `top100`, `iot`, `ot`, or `--ports 22,80,8000-8100`.
Budgets: `--max-hosts`, `--max-ports`, `--max-probes`, `--rate`, `--timeout`,
`--max-time`. A budget that stops the run early is written in the report as a
limitation. Note what `--rate` does and does not control: it paces when a probe
*starts*, so a probe or a passive window can still take the full `--timeout` and
wall time is not `probes / rate`. `--max-time` is the cap that actually stops a
run, passive windows included, and the report shows how long the run took.

## What a finding means here

- **Classification is inference**, not fact. It comes from the ports that
  answered, the MAC block, and announcements; the report labels it as such.
- **Counts name evidence, not intent.** The report separates addresses probed,
  addresses with evidence behind them, and addresses with a service observed. An
  address that never answered is not counted as a device, and a port is recorded
  as open only when a connection was actually established — a filtered port
  cannot be told apart from a closed one.
- A MAC from a locally administered block is reported as unattributable — the
  tool will not claim a vendor for it.
- A DNS answer is not a zone transfer. The transfer finding fires only when the
  QTYPE 255 query is answered as a stream — the SOA alone in the first message,
  then further messages. A single message with many records (the root zone answers
  that way) is recorded as an answer, not a transfer. An earlier live run reported
  "zone transfer is possible, 13 records" on two resolvers that only answered the
  query; `dig axfr` against the same resolvers says "Transfer failed", and that is
  how the rule was corrected.
- **Version observations are inventory only.** They are recorded so `vscan2026`
  can compare them against fix data; a version on its own is never a finding of
  risk.
- An address answered by the default gateway MAC is reported as proxy ARP, not
  as a device at that address.
- An ARP entry with no hardware address (FAILED/INCOMPLETE) is not counted as a
  device.
- UDP services are recorded only when a datagram answered; an unanswered UDP
  port cannot be told apart from a filtered one.
- A port the probe table does not know is recorded from an unsolicited banner
  only, and the label says the name came from banner content.

## Honest limitations

- Passive reading needs traffic to arrive. A quiet window means nothing was
  seen, not that no device exists.
- A frame the tool sent itself, read back on the raw socket, is not counted as a
  device. Announcements from addresses outside the scan subnet are reported as
  frames seen from this machine, not as devices on this segment, and the report
  names them.
- A kernel ARP entry counts as a device only when the kernel has an answer for it. An entry
  in STALE, DELAY or PROBE state is reported as a cached entry, not as a device confirmed
  present, and the report names those addresses; confirming one needs an ARP request (gated)
  or a service response. An entry with no hardware address (FAILED or INCOMPLETE) means the
  kernel asked and got no answer, so it is not evidence a device is present.
- This machine's own address is not counted as a discovered device: the tool does not report
  itself as a neighbour. An independent scanner that counts its own reply lists it, and the
  report states that difference.
- A captured frame whose sender protocol address is 0.0.0.0 names a device by hardware
  address only, so it does not become a host entry; the hardware address is recorded.
- The report names the network (for example `198.51.110.0/24`), not the interface address.
- A service that only answers when asked is recorded as open, not identified. Opening the
  connection is not the gated action — the protocol query is — so a refused gate still
  records the connection it was allowed to make ("connection established, gated check not
  run") and names the gated id it did not run. UDP is excluded: an unanswered UDP port
  cannot be called open, so no UDP connection claim is recorded.
- A service name is recorded only when the service answered. A port number's conventional
  name is kept in the report as a hint (`port_label`), not as the service name, because a
  handshake alone cannot name a service — an independent scanner names the same port from its
  service table, and that difference is labelled as method, not as a finding.
- Loopback addresses are not network exposure: findings for a service bound to
  127.0.0.1 are downgraded for that reason.
- The tool reports what answered, from this machine's view. DNS recursion, for
  example, is "this client could get a recursive answer".
- Raw-socket features need root; the report lists them as "needs root" and
  marks what was not attempted when running unprivileged.
- A runtime deprecation is recorded in the report instead of printed over it.
  The check still ran, so a quiet report does not mean a check was skipped.
- TLS findings are this machine's handshake view: the certificate is read as
  presented with verification off (`CERT_NONE`), so "self-signed" means issuer
  equals subject — no trust root was consulted and no chain was validated. The
  report states this whenever a TLS observation is recorded.
- Findings that could be checked with an independent tool were checked that way
  (telnet banner, `dig axfr`, `curl -X TRACE`, `openssl x509`); where a finding
  could not be checked independently, the README and the report say so rather
  than implying it was confirmed.

## Testing status

`bash tests/run_tests_net.sh` — 31 checks, all passing (2026-12-12): compile +
`--version`, the gated catalogue matching what the code actually gates, gate
refusal (nothing gated runs without approval and nothing is tagged), gate
approval audit trail (the executed id is recorded and the observation is tagged),
honest reporting when raw sockets are unavailable, unknown-port banner read
(labelled as content-based, limitation stated), a closed port is not recorded as
open and connections are counted only when established, hosts-file handoff
(parses with cfgscan's own rule, suggested ids exist in cfgscan's catalogue),
exit-code guards (missing hosts file, bad port spec, unknown gated id,
out-of-scope subnet, `--exclude` naming the interface given by `--iface`), every
documented flag is read by the code (an accepted-but-unused flag fails the
suite), `--exclude` is actually applied and reported, the `--tls` rule (no
handshake unless asked), the wall-clock budget (a passive window cannot outlive
it, and the report shows elapsed time with the reason), a runtime deprecation is
recorded in the report rather than printed over it, the loopback rule, and the
probe encodings checked
against the field layouts in the specs (ARP offsets, NTP mode bits, DNS
QR/RA/RCODE, SMB2 header offsets, UDP destination port at 2:4, DNS resource-record
fixed part 10 bytes, and a refused AXFR not reported as a
transfer).

Five checks record the corrections found by cross-checking against `nmap` 7.98
and by reading the kernel's own answers:

- **port state against `nmap` on the same loopback ports** — every port netmap
  records must be open in `nmap`, and every port `nmap` finds open must not be
  missing from netmap; a port both agree is closed must not be recorded.
- **a refused gate still records the connection** — opening a TCP connection is
  not the gated action, the protocol query is, so a refused gate records the
  connection as evidence ("connection established, gated check not run") and the
  gated id it did not run, and does not name a service. The check chooses any
  gated probe whose port is free and asserts the gate id that probe names, so a
  well-known port held by another process cannot make it fail for the wrong reason.
- **a connection that answers nothing is still an open port** — a listener that
  accepts and answers nothing must be recorded as open with the handshake as the
  evidence, `open_ports_recorded_without_answer` must count it, the report must say
  that a service name cannot come from a handshake, and `nmap` must agree on the
  state. This is the path that had been dropping four open ports on a real host.
- **a kernel ARP entry counts as a device only when the kernel has an answer for
  it** — `cache_entry_confirmed()` separates REACHABLE/PERMANENT (an answer) from
  STALE/DELAY/PROBE (cached, no answer at scan time); the meta counts carry both,
  and the report names the cached-only addresses as cached entries. A frame whose
  sender protocol address is 0.0.0.0 names a device by hardware address only and
  does not become a host entry.
- **the tool's own address is not counted as a neighbour** — an entry for it exists
  only when something answered on it, and that entry is labelled `own`; the meta
  counts show neighbours and own entries separately, and the report says which is
  which.

Test servers bind dynamically chosen free ports so an interrupted run cannot make
a later run fail for the wrong reason. Where a check needs a port the probe table
maps to a specific probe, an interrupted earlier run holding that port makes the
check report itself as skipped rather than guessing a port; that happened once on
this host, and the clean run is the 31/0/0 one quoted above.

A layout check is not a path check. Two conditions — the UDP destination port and
the DNS resource-record length — passed on the layout while the capture path itself
recorded nothing, because one pass had "fixed" the code to read the UDP length
field as if it were a port. What proves the path works is the end-to-end test: a
shape-correct packet sent to a listener on loopback while the fallback is in use,
which decoded the mDNS name, the SSDP NT/USN/Server, and the BOOTP options. The
ARP-frame rules (sender fields name the device, a frame the tool sent itself is not
a device, proxy-ARP answers belong to the gateway, sweep replies are not counted
twice, a frame with no sender hardware address names no device) are checked by
feeding synthetic frames through the classifying function, not by searching the
source for the comment that states the rule. That check found a real gap: a frame
with no sender hardware address was being counted as a device.

Probe encodings were re-derived from the protocol specs and checked against a
loopback responder that answers each protocol the way a correct permissive server
would (DNS with RA set and a multi-message AXFR stream, NTP mode 6, ONC RPC DUMP,
SMB2 null, LDAP bind + one search, Modbus with read function codes, BACnet NPDU,
ISAKMP header, Mongo OP_MSG, VNC version line). The same run exercises all 30
gates: 28 findings, all 30 ids executed, and every service with a gate id has
the gate recorded against it. They are not validated against real production
services.

## Cross-checked against nmap (2026-12-11 and 2026-12-12)

`nmap` 7.98 is installed on this host and is used as the independent authority for port
state. It is not used as the authority for service naming: nmap names a port from its
service table, while netmap names a service only when the service answered a query it was
allowed to send. That distinction is recorded as a method difference, not as an error.

**Loopback, same ports, both tools (measured 2026-12-12):** three ports — one mapped to the
HTTP probe, one to the RESP/Redis probe, one closed. `nmap -Pn --reason` reported
`open (syn-ack)`, `open (syn-ack)`, `closed (conn-refused)`. netmap recorded the two open
ports and not the closed one, so port state agrees exactly. On the RESP port netmap wrote
"connection established, gated check not run" with `gate_not_run: redis-ping` when the gate
was refused — the connection is the observation it may make without approval, the protocol
query is the gated action. With the gate approved the same port was named `Redis` because
`PING` was answered (`recv:PING` recorded by the responder); nmap, which sends nothing, can
only call that port open or `tcpwrapped`. The closed port was not recorded as open by either
tool, and no finding was tagged with a gated id when the gate was refused.

Addresses in the run records below are written as roles, so the repository does not name a
live network: **this host** is the machine the tool ran on, **the resolver** and **the gateway**
are the two addresses that answered DNS, and **segment host A**, **B** and **C** are three other
addresses on the same /24. The counts are exactly as measured.

**Real subnet (the local /24, root, 2026-12-11 and 2026-12-12):**

- Device count differs for a stated reason. `nmap -sn` counts a host as up when something
  answers its probes; netmap counts an address as a device when the kernel has an answer for
  it (REACHABLE or PERMANENT) or when a service answered. The measured runs: 18 netmap
  entries against 15 hosts up on 2026-12-11 (4 netmap entries came from STALE/DELAY/PROBE
  cache entries, reported as cached-only, not as confirmed present), and 18 against 16 on
  2026-12-12 where the entries split as 3 confirmed by a live answer, 14 from cache entries
  with no answer at scan time, and 1 recorded from a service answer. nmap listed this host
  because it counts its own reply; netmap does not report itself as a
  neighbour and states that as a limitation.
- **Two hosts nmap does not list are not errors.** segment host A and segment host B were
  recorded by netmap as open at 49152 while `nmap -sn` did not count them up, because nmap
  prunes a host whose scanned ports are all closed or filtered. An independent `nmap -Pn`
  re-scan reported both ports open, and a direct `socket.create_connection` to each
  succeeded — so netmap's claim was right and nmap's host-up count was the narrower view.
- **Ports nmap found open that netmap had not recorded** (7–9 on the resolver and on this
  host) were all gated probes: netmap had opened the connection but had not been approved to
  send the query. That is the gap the `open_only()` change closed — a refused gate now
  records the connection as evidence instead of recording nothing, so the same port set now
  agrees. The only probe in the 103-entry table that used to make a service claim on a
  closed loopback port was `p_printer`; it now claims nothing on a failed connect.
- **The second gap the comparison found**: on the paired 2026-12-12 run (same 10 ports, same
  subnet) nmap recorded 2,560 port states with 16 open, netmap recorded 18 device entries
  (3 confirmed by a live kernel answer, 14 from cache entries with no answer at scan time,
  1 from a service answer) and 12 claims — all 12 confirmed by nmap, none disagreed. Four
  ports nmap found open were missing from netmap: the resolver, ports 21, 22, 25 and 80.
  A connection was established there, but the protocol query got no answer, so the probe
  returned nothing and the port was not recorded. A direct `socket.create_connection` re-check
  showed all four open, so nmap was right and netmap was under-reporting. The rule now is
  that an accepted connection is itself the observation, recorded as
  "connection established, protocol query answered nothing"; the conventional port name is
  kept as a hint, not as the service name, because nothing answered to name it.
- DNS is excluded from the connection-record rule: its gate is a UDP query, and an
  unanswered UDP port cannot be called open, so no UDP connection claim is made.

**The same 10 ports re-run after the fix** (2026-12-12, root, same subnet; nmap run
`nmap_final3.xml`, netmap run `netmap_final3`):

- nmap recorded 2,560 port states, 14 open. netmap recorded 15 device entries — 14
  neighbours plus this machine's own address — and 15 claims. Every claim netmap made was
  checked against nmap: 14 confirmed, 1 disagreed, and no port nmap found open was missing
  from netmap.
- The one disagreement is segment host B at 49152: netmap recorded it as open because the
  connection was established, nmap recorded it as `filtered (no-response)`. A direct
  `socket.create_connection` immediately after the run established the connection on three
  consecutive attempts. Both statements are true for the moment each tool measured: the port
  accepts a handshake but did not answer nmap. netmap says its evidence is the handshake, so
  the disagreement is a difference of what each tool observed at that time, not a wrong count.
- This machine's own address is now labelled `own` rather than counted as a neighbour. The
  earlier run recorded this host's own address as an entry while the limitations said the tool
  does
  not report itself as a device, so the numbers did not add up. The entry exists because a
  service answered on it (the SSH banner), which is a real observation, and the meta counts
  now split it: 15 recorded = 14 neighbours + 1 own entry. An independent scanner that counts
  its own reply lists that address as a device.
- The three addresses `nmap -sn` counted up that netmap did not record (`147`, `150`, `81`)
  had no usable kernel ARP entry at read time and answered no probe, so netmap counted them as
  probed without evidence. The difference is the moment and the source of the answer, and the
  report names which addresses were confirmed by a kernel entry, which came from a cached
  entry, and which were only probed.

## Live run on this network (2026-12-10)

the local interface, the local /24, run as root, 40 hosts and 40 ports per host, rate 10/s,
timeout 2 s, probe budget 400, time budget 420 s. Numbers are from that run, and each
one names the evidence behind it:

- **41 addresses probed, 41 with evidence behind them, 3 with a service observed** —
  the hosts file lists only addresses that answered: the resolver (23, 53),
  the gateway (53, 80, 443), segment host C (80).
- **174 connect attempts, 165 of them failed, 9 established.** The 165 are not
  reported as open services. The run stopped on the time budget at 421 s after 291
  probes, and the report says so.
- **11 findings: 0 critical, 0 high, 4 medium, 2 low, 5 info** → exit code 0, because
  no HIGH or CRITICAL was present.
- **8 ARP records**: 3 sweep replies and 5 passively captured frames. One captured
  frame was this tool's own request read back on the raw socket and was not counted as
  a device. 37 kernel ARP entries had no hardware address (FAILED or INCOMPLETE) and
  were not treated as devices.
- 14 of the 30 gated checks executed, 16 skipped. No gated check ran without approval.

Three findings were checked with an independent tool rather than trusting the scanner:
`dig axfr` against the resolver and the gateway says "Transfer failed", which
matches the INFO "answered the QTYPE 255 query, transferred nothing"; `curl -X TRACE`
to segment host C returns 200; `dig` shows `ra` set for both resolvers. The mDNS
listener could not bind 5353 because avahi holds it, and the DHCP reply could not be
read because port 68 is held by another process; that window saw no announcements,
which is reported as a limitation, not as "no device exists". The TLS observations are
this machine's own handshake view (the certificate is read as presented, with no
trust root consulted and no chain validated), so they are labelled as not
independently validated; the certificate name seen on the gateway was confirmed by reverse
DNS on that address, which answers a private local name for itself. The name itself is a live
network identifier, so it is not reproduced here.
