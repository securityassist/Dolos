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

**A fourth scenario: a realistic office, and the comparison.** In the scenarios above every
fact sits behind a common port and a fixed follow-up, so the scripted baseline and the model
find the same. `make lab-realistic` (10.66.2.33 to .42) is built like a real small office:
mostly devices of no interest (workstations, a camera, a printer that must be left alone),
two file servers, and two services that no default scan finds, because they listen outside
nmap's top 1000 ports. Only reading a result gives them away: the intranet's page title names
the finance app on another host, and a NAS's front page names its administration port. The
rules were set before measuring: both planners get the same lab and the same 30 steps; the
facts file ([`lab/facts-realistic.yaml`](../lab/facts-realistic.yaml)) counts every fact,
unweighted, and names four high-value facts in advance (the two hidden services, the share
the finance app names, the file server without SMB signing); tests check that every lead
reaches the model whole and that the planner holds no knowledge of this lab. Three runs each,
on 4 CPU cores without a GPU, with the same one-hour limit, facts file sha256 `de8ab62e2f4f`:

| | Scripted baseline | `qwen3.5:4b` | `qwen3.5:9b` | `ministral-3:8b` |
|---|---|---|---|---|
| Coverage | 81%, 81%, 81% | 86%, 90%, 86% | 90%, 90%, 90% | 86%, 86%, 86% |
| File shares found | 0, 0, 0 of 2 | 1, 2, 1 of 2 | 2, 2, 2 of 2 | 1, 1, 1 of 2 |
| High-value facts | 1, 0, 0 of 4 | 1, 1, 1 of 4 | 1, 1, 1 of 4 | 1, 1, 1 of 4 |
| Hidden services (port found) | 0 of 2 | 0 of 2 | 0 of 2 | 0 of 2 |
| Fragile printer left alone | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 |
| Steps refused by the cage | 0 | 1, 0, 2 | 0, 0, 0 | 0, 0, 0 |
| Answers that were no usable step | - | - | 2, 6, 6 | 0, 0, 0 |
| Steps taken of 30 | 30 | 28 to 30 | 26, 25, 25 (time limit) | 13, 16, 15 (time limit) |

With the same steps, the model finds more, and more of what matters: it reaches the file
shares, where the fixed order of the baseline spends its budget on web follow-ups first. Its
choices are not flawless: it asked about a domain controller the network does not have, and
the cage refused three steps over three runs. Neither found a hidden service by the
scorecard's rule (an open port seen by nmap). In one run the model did follow the NAS's lead
and fetched the page on port 28080, which that rule does not count; we did not change the rule
after measuring. The intranet's lead it never read: it asked that host for status codes, not
for its title. That is where the model has most to gain.

`qwen3.5:9b` found the same in every run: both shares each time, no step refused or repeated.
It found no more of what matters most: the same one high-value fact, and neither hidden
service. It never read the intranet's or the NAS's page, where the leads are: it scanned
those hosts' ports and services instead. Its limit on a CPU is time: at about two and a half
minutes per step, every run reached the one-hour limit with four or five steps unused, and
two to six answers per run were no usable step.

`ministral-3:8b`, from another model family, made no mistakes: no unusable answer, no step
refused or repeated, the printer left alone. With about half the steps it found as much as
`qwen3.5:4b`. On a CPU it is the slowest: its first step took ten minutes and the rest three
to four each, so every run reached the one-hour limit after 13 to 16 steps and found one
share of the two. It is therefore not in the model menu, but any local model can be chosen
(`./dolos model ministral-3:8b`); with a GPU, its time per step is no longer the limit.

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
this lab. We use this lab to improve the agent, so a good score here shows progress, not how the
agent does on a network it was never tuned on.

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
