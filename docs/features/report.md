# The report

The report is a work list, not a description. It answers two questions, in this order.
`out/report.md` and the dashboard (where it is the first card once a run has ended) show the
same parts:

- **Summary:** how many hosts were found, how many routes to close, and whether your SOC saw
  the run (or that this is not checked yet).
- **Part 1: what an intruder learns.** *Close these routes*, most impact first, with a concrete
  action per host; *Hosts and services*: every live host, its maker and what runs on each
  open port, with notes such as a fragile device that was left alone; *[Known exploited
  vulnerabilities](known-exploited.md)*; and the *network segments*.
- **Part 2: would your SOC have seen it.** *Your SIEM*: the result of
  [`dolos compare`](siem-matching.md), per technique seen or missed and what to
  do. Until you have run it, this part gives the three steps. *Find each step in your SIEM*:
  per step the UTC time, how long it took, the technique, the exact command, the target and
  what Dolos's sensor logged, to look it up in your own logs. *Where to place a decoy*: the
  [three places](decoys.md) where a decoy pays off most. *Visible on the
  network*: what Dolos's own sensor recorded of each technique. That is a witness, not a
  verdict: if your SIEM missed something that was visible here, the data existed, and the
  gap is in what your SOC collects or in its rules.
- **Appendix:** A. the [Dolos rule pack](detections.md#where-the-rule-pack-falls-short) run on Dolos's own
  sensor (which of the shipped rules caught what, what would make them catch the rest, and
  [at what pace they go blind](detections.md#at-what-pace-the-rules-go-blind)); B. when each step showed up in
  the logs; C. the evidence per route; and who drove the run, with the agent's trace.

```text
planner: local LLM agent (qwen3.5:4b): it chose every step
found: 18 live hosts, 7 with open ports
to close: 2 route(s)
your SOC: not checked yet; run out/sentinel_query.kql (or the .spl / .esql) in your SIEM,
export it, then `dolos compare export.csv`

Dolos rule pack on Dolos's own sensor (appendix A; not a verdict on your SOC):
  FIRES   tcp_port_scan                  18 rows  Dolos - TCP port scan against a single host
  ...
```

When a run ends, Dolos loads its own sensor's telemetry from that run into Kusto and
writes `out/report.md`. In your own network Dolos only has its own sensor: the servers' logs
(sshd, web server, Samba) are in your SIEM, not in Dolos. Rules that need those logs report
**no telemetry** instead of a blind spot; check them in your SIEM. To get the network-side
picture from more than this one host, point the sensor at a SPAN or mirror port
(`ZEEK_INTERFACE` in `config/sensor.env`). Either way the sensor only records traffic to or
from the Dolos host (`ZEEK_FILTER`, written by `dolos init`): it sees Dolos's own scans and
never logs other users' connections. `./dolos up` and `./dolos start` warn when the sensor
cannot record: when it cannot write its logs, or when the host's address no longer matches
the filter (after a change of network, run `./dolos init` again). A report without any
telemetry says so at the top, instead of a silent "no telemetry" on every rule. Import the rules in
[`detections/`](../../detections) into your own Sentinel to see what fires there, and
[match the run with your SIEM](siem-matching.md) to see what your SOC
saw of it.

## Network segments

Every run also shows **which network segments Dolos can see from where it stands**: in the
scan results, and in a "Network segments" section of `out/report.md`. Per segment: how Dolos
reaches it (on its own segment, or via which router), how many live hosts, the roles they play
(domain controller, file sharing, web, database, remote management, printers, OT), and where
filtering shows. Dolos does not judge whether a segment should be reachable from there; that is
for whoever reads the report.

```text
network segments seen from here (traceroute on):
  10.66.2.0/24       same segment as Dolos; 4 host(s): web 1, remote management 1, file sharing 2, domain controller 1, DNS 1
  10.66.3.0/24       via 10.66.2.254 (1 hop); 2 host(s): web 1, file sharing 1
  seen outside the scope, not scanned: 10.66.2.254
```

- **Built from the run's own results.** Whether nmap saw a host's Ethernet address: then it
  is on Dolos's own link, whatever its TTL says, and a lowered TTL there is listed as a device
  that forwards traffic itself (a mesh access point, a VM host). The TTL of each answer to the
  sweep (how many routers lie in between), port states (filtered: no answer at all; closed: reached, nothing
  listening), the first answer coming over TCP while ICMP stays silent, interfaces a device
  reports over SNMP, and addresses in a zone a DNS server hands out. None of this sends an
  extra packet.
- **Traceroute is off by default.** With `segments.traceroute: true` in `scope.yaml` (asked by
  `dolos init`, or `--traceroute`) the sweep also traces the route to the hosts it finds, so
  the routers between segments show by address. The probes go only to hosts in scope, but the
  routers on the way answer them and may log it. The cage refuses a traced sweep unless the
  configuration turns it on, also when a model asks for it; every run's audit record says
  which it was.
- **The maker of a device**, from the Ethernet address that nmap already saw (hosts on
  Dolos's own link only), shows next to the host in the scan results as a hint of what it is.
  The address itself stays in the audit log.
- **Nothing outside the scope is scanned.** Networks and addresses that show up outside it (a
  router, an SNMP interface, a DNS record) are listed as *seen, not scanned*, and the cage
  would refuse them as a target anyway. So are host names from certificates.
- **Names devices announce (on by default, sends nothing).** Devices call out their names to
  everyone on the link (mDNS, LLMNR, NBT-NS). The sensor filter lets those multicast and
  broadcast name packets in, nothing else of other hosts, and `passive_discovery` reads them
  back during the run. It keeps only a host name tied to an in-scope, not excluded address,
  never a user name and never the names a device merely asked for. Device names can still hold
  a person's name ("iPhone-van-Jan"): they fall under `retention_days` like the rest of the
  output. Off with `segments.passive: false` (or `dolos init --no-passive`).
- **ARP sweep.** `ping_sweep` with probes `arp` finds hosts on Dolos's own segment that drop
  every ping. ARP stays on the link: no network log records it, no rule sees it.
- **IPv6 (opt-in, only listed).** With `segments.ipv6: true` and the interface to ask on,
  `ipv6_discovery` sends one ICMPv6 echo to all nodes on the link and lists the addresses that
  answer. They are never scanned; excluded hosts may answer too, which is why it is off unless
  agreed.
- **Limits.** A firewall on a host looks the same as one on the way; NAT and VPN hide hops;
  without traceroute, routed segments are an estimate from the TTL.

`make lab-segments` adds a second segment (10.66.3.0/24) behind a router that drops ping, SSH
and RDP, and runs a traced scan of both.

## Close these routes

The work list comes from **what an attacker could try next**, given what the run saw. This is
analysis on paper: Dolos tests none of it, and the cage has no action that could. Each route
has a fixed impact class, by what an attacker would gain: **high** for accounts or the domain
(passing on a logon, certificate enrollment, known accounts with a place to log on, and, after
an [assumed-breach](assumed-breach.md) run, service accounts to crack offline),
**medium** for data or a foothold (shares, exports, SMBv1, trusts, remote management), **low**
for information (zone transfer, SNMP, WordPress, mail). Within a class, routes that need the
fewest assumptions come first, then those on most hosts. Every route carries an action per
host: require SMB signing there, raise the minimum password length from 7 to 12, limit that
export to named clients. The evidence behind each route follows further down, with
references to maintained standards for the fix:

```text
### 1. Passing on a logon to a server without SMB signing

- Seen:
  - 10.66.2.12 does not require SMB signing
- Possible next steps, not tested: intercept a logon on the network and pass it on to this server (T1557.001).
- Only works if: the attacker can intercept a logon, for example on the same segment; the intercepted account has rights on this server.
- Close it: Require SMB signing on servers and clients; turn off LLMNR and NetBIOS name resolution.
- References: ATT&CK mitigations M1037 Filter Network Traffic, M1042 Disable or Remove Feature or Program. CIS Controls v8.1 safeguards 4.1, 12.2. Microsoft: 'Microsoft network server: Digitally sign communications (always)'; 'Turn off multicast name resolution (LLMNR)'.
- Where it would show: Logons (Windows event 4624) whose workstation name does not match the source address.
```

- **Fixed rules find them, not AI.** Twelve rules in [`paths.py`](../../src/pta/planner/paths.py)
  derive the routes from the findings, so the same findings always give the same work list.
- **Evidence and assumptions are kept apart.** Each route names what the run saw and what
  Dolos does not know. Something that was not measured never counts as evidence. There is no
  risk score: the impact class is fixed per route and explained above.
- **The advice cites its sources.** Each route names the
  [MITRE ATT&CK](https://attack.mitre.org/) mitigations linked to its techniques (Enterprise
  ATT&CK v20.1), the [CIS Controls](https://www.cisecurity.org/controls) v8.1 safeguards by
  number (their text is CIS's), and, for Windows, the exact Group Policy setting or Microsoft
  guidance. Routes outside Windows have no Microsoft entry rather than an invented one.
- **The summary: the model orders, the rules supply the facts.** The report opens with at
  most three routes to close first. After a run with the local model, the model chooses them
  and adds one sentence each on why; its answer can only name routes the rules found, and a
  sentence that names an address, name or number not in that route's findings is dropped.
  Everything else on the line (impact class, hosts) comes from the rules. Without a usable
  answer, the summary is simply the routes with the most impact.
- **Not a manual.** No commands, tools or exploits, and no lookup of known vulnerabilities by
  version.
- **You can leave it out.** `attack_paths: false` in `scope.yaml` keeps the paths out of the
  report, the results and the audit log.

An empty list does not prove that there is no path, only that these rules found none.

## Why the agent took each step

The run's trace ("Who drove the run" in the report, and the dashboard's step list) explains
every step:

| Column | Where it comes from |
|---|---|
| **Goal** | The agent's objective, 1 to 5 ([the five goals](../how-it-works.md#the-ai-is-in-the-drivers-seat)). The model names it; for a scripted step it follows from the action. |
| **Builds on** | The earlier steps whose results led to this one. The model names them; Dolos keeps only steps that exist and that the cage allowed. |
| **Why** | The model's own thought, or the scripted planner's note. |
| **Expected** | What the model expected to find, in its own words. |
| **Learned** | What the step actually returned, as Dolos read it from the output: by fixed rules, not by the model. Shown for the model's steps: it is the same line the model reads back. |
| **Cage** | Allowed, or refused and why. |

The goal, the steps it builds on and the expectation are written to the audit log with each
action (`explain`), next to the thought. A small model may leave them out; the step still runs.
