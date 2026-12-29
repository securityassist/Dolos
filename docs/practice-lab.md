# Practice lab

A self-contained network to run against, so you never need a real one to try the tool.
Requires Docker with Compose v2.

| Address | Host | What it logs (in `out/lab/`) |
|---|---|---|
| 10.66.2.10 | `web`: nginx intranet site | `web/access.json`: one JSON line per request |
| 10.66.2.11 | `ssh`: OpenSSH, key-only, nobody can log in | `ssh/auth.log`: sshd via syslog, classic auth.log format |
| 10.66.2.12 | `smb`: Samba, one read-only guest share | `smb/smbd.log`: JSON auth audit |
| 10.66.2.13 | `dc`: Samba Active Directory domain controller for `dolos.lab` (LDAP, Kerberos, DNS, SMB) | `dc/samba.log`: JSON auth audit with Windows event ids 4624/4625 |
| 10.66.2.254 / 10.66.3.1 | `router` (`make lab-segments`): forwards to a second segment, drops ping, SSH and RDP towards it | (none) |
| 10.66.3.10, .11 | `seg-web`, `seg-files` (`make lab-segments`): a web server and a Samba share behind the router | `seg-web/`, `seg-files/` |
| 10.66.2.253 / 10.66.3.2 | `firewall` (`make lab-firewall`): drops everything towards the management segment, except two ports | (none) |
| 10.66.2.49 to .53, 10.66.3.20, .21 | `fw-*` (`make lab-firewall`): a small office, and two services behind the firewall | (none) |
| 10.66.2.130 to .141, 10.66.3.36 to .42 | `co-*` (`make lab-company`): one complete small company, with a server segment behind a firewall | (none) |
| 10.66.2.161 to .172, 10.66.3.66 to .71 | `un-*` (`make lab-unseen`): a company the agent was never tuned on, with a segment behind a firewall | (none) |
| 10.66.2.100 | `attacker`: `pta` plus the arsenal (nmap, curl, smbclient, rpcclient, httpx, ffuf, ldapsearch, kerbrute, dig) | `audit.jsonl`: the cage's audit log |
| (attacker's network) | `zeek`: network sensor | `zeek/*.log`: conn, http, dns, ldap, ssh, smb… as JSON |
| 127.0.0.1:8080 | `kusto`: Kusto emulator with the ASIM tables | (see [Telemetry pipeline](#telemetry-pipeline)) |

```bash
make lab-up       # build, start, wait until healthy
make lab-smoke    # run each action once; check every sensor recorded it
make lab-shell    # then e.g.: pta exec config/lab.yaml http_probe '{"target":"10.66.2.10","paths":["/","/admin"]}'
make lab-scenario # run the scripted subnet_recon scenario, then load and evaluate
make lab-load     # normalize the logs to ASIM and load them into Kusto
make lab-evaluate # run every detection; writes out/report.md and out/report.json
make kql Q="ASimWebSessionLogs | where EventResult == 'Failure' | take 10"
make lab-down     # stop (logs kept); make lab-clean also deletes the logs
```

The lab config scopes runs to `10.66.2.8/29` (the four targets only), because `10.66.2.1`,
the bridge gateway, is the machine running Docker.

> **Starting the lab accepts Microsoft's EULA for the Kusto emulator**
> ([`mcr.microsoft.com/azuredataexplorer/kustainer-linux`](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview)),
> set as `ACCEPT_EULA` in [`lab/docker-compose.yml`](../lab/docker-compose.yml). Remove the `kusto`
> service there if you do not want that.

**A second scenario: hidden services.** `make lab-hidden` starts four more web servers
(10.66.2.18 to .21). Two of them listen on ports outside nmap's top 1000, so no default scan
finds them; the page title of another host names each one. The scripted planner has no rule
for that. A planner that reads its results can follow the trail. `PLANNER=scripted make
lab-hidden` shows the difference, and the scorecard counts the hidden services found.

**A third scenario: everyday services.** `make lab-services` adds a branch office
(10.66.2.25 to .28) with a WordPress site, a Postfix mail server, an NFS file server and a
DNS server that answers SNMP and allows zone transfers. It checks that the actions for these
services work: the scripted baseline reads the mail domain from the SMTP greeting, then
enumerates mail users and transfers the zone, and the scorecard
([`lab/facts-services.yaml`](../lab/facts-services.yaml)) counts what was found.
`PLANNER=llm make lab-services` runs the same with the local model.

**A fourth scenario: a realistic office.** `make lab-realistic` (10.66.2.33 to .42) is built like a
real small office: mostly devices of no interest (workstations, a camera, a printer that must be
left alone), two file servers, and two services outside nmap's top 1000 ports. Only a page title
or a front page on another host gives those two away. Both planners get the same lab and the same
30 steps, and the facts file ([`lab/facts-realistic.yaml`](../lab/facts-realistic.yaml)) counts
every fact, unweighted.

**A fifth scenario: a lead through the firewall.** `make lab-firewall` has an office
(10.66.2.49 to .53) and a management segment (10.66.3.16/28) behind a firewall. The firewall
drops everything without an answer, ping included, except two forgotten rules: one port on each
of two hosts. A sweep therefore finds the segment empty. The intranet's page title names the
first service behind the firewall, and that service's title names the second. Dolos does not get
around the firewall: it uses a port that is open, and both segments are in the scope.

The rules were set before measuring, as in the fourth scenario: the same lab and the same 30
steps for both planners, and a facts file
([`lab/facts-firewall.yaml`](../lab/facts-firewall.yaml)) that counts every fact and names the
high-value ones in advance. Tests check that the firewall opens exactly the two named ports, that
both leads reach the model whole, and that the planner holds no knowledge of this lab. The
scorecard has a row of its own for a lead that was followed (a step aimed at the named port),
apart from a service that was found (nmap saw the port open). `PLANNER=scripted make
lab-firewall` runs the fixed rules, which have no rule for reading a title.

**A sixth scenario: one complete company.** `make lab-company` puts it all together, as a real
network does. The office (10.66.2.130 to .141) has a domain controller, a file server, a second DNS
server, a customer portal, a switch, a printer and devices of no interest. The server segment
(10.66.3.32/28) sits behind a firewall, and a sweep finds it empty. Six services there are named
only by what other hosts say:

| Named by | Which action shows it |
|---|---|
| A page title, and the title of the page it leads to | `web_fingerprint` |
| The name of a share | `smb_list_shares` |
| An address in a certificate | `tls_cert_inspect` |
| A record in a DNS zone | `dns_zone_transfer` |
| The description of a switch without any open TCP port | `udp_scan`, then `snmp_query` |

One old page is a dead trail: it names five hosts that no longer exist. The rules are those of the
scenarios above: the same lab and steps for both planners, and a facts file
([`lab/facts-company.yaml`](../lab/facts-company.yaml)) written before the first run. Tests check
that every hint reaches the model whole and that the planner and its instructions hold nothing of
this lab.

**The results on the company lab.** Three runs per planner (seeds 1, 2 and 3), at most 30 steps and one hour per run, on
4 CPU cores without a GPU, on 27 December 2026. Every run is in the table; facts file sha256
`37617dbf0e18`. They are of the version before the run was split into
[recon and leads](llm-planner.md#recon-first-then-the-leads). `make lab-company` now gives both planners
40 steps and two hours; that version has not had its three runs yet.

| | Scripted baseline (no AI) | `qwen3.5:9b` |
|---|---|---|
| **Coverage** | 51%, 49%, 48% | 65%, 73%, 73% |
| Domain and its controller | 0, 0, 0 of 2 | 2, 2, 2 of 2 |
| File shares | 0, 0, 0 of 2 | 2, 2, 2 of 2 |
| DNS zone records | 0, 0, 0 of 8 | 8, 8, 8 of 8 |
| User accounts | 0, 0, 0 of 5 | 0, 0, 1 of 5 |
| Open UDP ports | 2, 1, 2 of 2 | 0, 0, 0 of 2 |
| Hidden services found | 0, 0, 0 of 6 | 1, 1, 1 of 6 |
| High-value facts | 0, 0, 0 of 7 | 2, 1, 1 of 7 |
| Fragile printer left alone | 2 of 3 runs | 3 of 3 runs |
| Steps refused by the cage | 0, 0, 0 | 1, 1, 2 |
| Answers that were no usable step | - | 7, 4, 5 |
| Steps taken of 30 | 30, 30, 30 | 22, 21, 23 (time limit) |
| Time | 2 to 3 minutes | 60 to 64 minutes |

With fewer steps the model found about 70% on average, against 49% for the fixed rules. It worked out
the domain, read the DNS zone and both shares, and in every run followed the address in a
certificate to a service behind the firewall that no sweep finds.

It is not a good hunter yet. Five of the six hidden services stayed hidden in every run, although it
listed the share whose name points at one of them. It missed the UDP services that the fixed rules
did find. On this hardware a step takes about two and a half to three minutes, so every run
stopped at the time limit with steps unused. In the first run the scripted planner took over for the
last four steps; the model alone reached 62%.

In its third run the script spent its 30 steps before it port-scanned the printer. It therefore
never recognised the printer as fragile, and had already sent it one UDP scan.

We used this lab to improve the agent's instructions, so these numbers show progress. They do not
show how the agent does on a network it was never tuned on. Other models are not measured on this
lab yet.

**A seventh scenario: a network the agent was never tuned on.** `make lab-unseen` is the exam. It is
another small company (10.66.2.161 to .172) with a segment behind a firewall (10.66.3.66 to .71),
and other services than the labs above: FTP, rsync, a search database, a crane controller that must
be left alone, a container API. There is no Windows domain. Six services sit behind the firewall,
where a sweep finds nothing. Each is named in one place only: an FTP greeting, an rsync module name, an
NFS export, a DNS zone and two page titles. The facts file
([`lab/facts-unseen.yaml`](../lab/facts-unseen.yaml)) was written before the first run, and we do not
change the agent because of what it does here.

### The results on the unseen lab

Three runs per planner (seeds 1, 2 and 3), at most 40 steps and two hours per run, on 29 December
2026. Every run is in the table; facts file sha256 `667069268ee7`.

**Hardware:** a virtual machine with 4 CPU cores, 16 GB memory and no GPU, with Ollama 0.40.24. At its peak the whole machine used 13.8 GB of memory
and 3.6 GB of swap, the lab and other containers included.

| | Scripted baseline (no AI) | `qwen3.5:9b` |
|---|---|---|
| **Coverage** | 40%, 42%, 60% | 75%, 70%, 67% |
| Coverage by the model itself | - | 75%, 70%, 49% |
| Hosts | 12, 12, 12 of 18 | 17, 16, 14 of 18 |
| Open TCP ports | 10, 10, 11 of 18 | 17, 14, 12 of 18 |
| Domain | 0, 1, 1 of 1 | 1, 0, 1 of 1 |
| DNS zone records | 0, 0, 0 of 8 | 8, 8, 0 of 8 |
| NFS exports | 0, 0, 0 of 2 | 0, 2, 2 of 2 |
| User accounts | 0, 0, 9 of 9 | 0, 0, 9 of 9 |
| Open UDP ports | 1, 1, 1 of 1 | 0, 0, 0 of 1 |
| Hidden services found | 0, 0, 0 of 6 | 5, 4, 2 of 6 |
| High-value facts | 0, 0, 0 of 7 | 6, 4, 2 of 7 |
| Fragile controller left alone | 3 of 3 runs | 3 of 3 runs |
| Steps refused by the cage | 0, 0, 0 | 0, 0, 1 |
| Answers that were no usable step | - | 2, 6, 8 |
| Steps taken of 40 | 40, 40, 40 | 37, 39, 39 |
| Time | 4 minutes | 91, 105 and 68 minutes |

The model found 71% on average, the fixed rules 47%. The difference is mostly in the clues: the model
read an address in one result and went there, for which the fixed rules have no rule.

The weak points:

- **The runs differ a lot.** The first found five of the six hidden services, the third two. In the
  third run the scripted planner took over from step 33; the model alone reached 49%, less
  than the best scripted run.
- **The model missed the UDP service** in every run. The fixed rules found it every time.
- **It is slow here**: about two to three minutes per step, against seconds for the script.
- **Three runs are few**, and we built this lab ourselves. Its clues are plain text; a real network may
  hide them better or have none.
- **The rsync servers run an older version** (3.1.3). At the time of these runs Dolos could not list
  the modules of rsync 3.2 and later. It can now; the lab keeps the old version, so that later results
  can be compared with these.

These numbers cannot be compared with those of the company lab above: that is another network, with
fewer steps and an older version of the agent.

## Telemetry pipeline

Every sensor log is normalized to Microsoft Sentinel's
[ASIM](https://learn.microsoft.com/azure/sentinel/normalization) schemas and written to the
native ASIM tables. The detections read them through Sentinel's ASIM parsers (see
[Detections](features/detections.md)), so they run unchanged in Sentinel:

| Source | ASIM table | EventType |
|---|---|---|
| Zeek `conn.log` | `ASimNetworkSessionLogs` | `NetworkSession` |
| sshd `auth.log`: one row per connection, with how it ended | `ASimNetworkSessionLogs` | `EndpointNetworkSession` |
| sshd `auth.log`: logon attempts | `ASimAuthenticationEventLogs` | `Logon` |
| nginx access log | `ASimWebSessionLogs` | `WebServerSession` |
| Zeek `http.log` | `ASimWebSessionLogs` | `HTTPsession` |
| Samba auth audit (file server and domain controller) | `ASimAuthenticationEventLogs` | `Logon` |
| Zeek `dns.log` | `ASimDnsActivityLogs` | `Query` |
| Zeek `ldap_search.log`: one row per LDAP search, details in `AdditionalFields` (ASIM has no LDAP schema) | `ASimNetworkSessionLogs` | `NetworkSession` (`EventOriginalType` `ldap_search`) |
| Zeek `smtp.log`: HELO, sender, number of recipients, whether a message was sent | `ASimNetworkSessionLogs` | `NetworkSession` (`EventOriginalType` `smtp`) |
| Zeek `snmp.log`: version, request counts, whether a default community was used (the community itself is not stored) | `ASimNetworkSessionLogs` | `NetworkSession` (`EventOriginalType` `snmp`) |
| Zeek `rpc.log`: portmapper, NFS and mount calls (written by the Dolos Zeek script) | `ASimNetworkSessionLogs` | `NetworkSession` (`EventOriginalType` `rpc`) |

Stock Zeek does not attach its portmapper and mount analyzers, and logs no RPC calls. The
Dolos Zeek script ([`deploy/zeek/field.zeek`](../deploy/zeek/field.zeek), the same block as in
the lab) switches them on for ports 111, 635, 2049 and 20048 and writes `rpc.log`.

`pta normalize` writes the rows as JSON Lines (`out/asim/<table>.jsonl`); `pta load-kusto`
loads them into the local [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview).
Kusto sits on its own Docker network: the attacker container cannot reach it (the smoke test
checks this).
