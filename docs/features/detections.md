# Detections

Dolos ships 22 Microsoft Sentinel scheduled analytics rules, one per file, in the format of the
Azure-Sentinel repository, so each can be imported into Sentinel as it is. They read the logs
you already collect, through Sentinel's ASIM parsers (see below), so it does not matter which
product recorded the recon. The rules come in two sets:

- **The default set**, [`detections/`](../../detections): 10 rules that an endpoint-heavy Sentinel
  can feed with Defender for Endpoint, Defender for Identity, and Windows or Linux logs.
- **The sensor set**, [`detections/sensor/`](../../detections/sensor): 12 rules that need a network
  sensor or a web server log of their own. Import them only if you have such a source. Where
  you have none, a [canary or decoy](#where-no-log-source-can-see-it-deception) catches the
  same recon better than a rule could.

By log type: 11 rules read network sessions, 4 web requests, 3 DNS queries, 3 authentication
events, and 1 combines all four. The report shows for each rule which Sentinel source can carry
it ("In Sentinel" in the rules table).

**Default set**

| Rule | Severity | ATT&CK | Fires on | Caught in an endpoint-heavy Sentinel by |
|---|---|---|---|---|
| [`tcp_port_scan`](../../detections/tcp_port_scan.yaml) | Medium | T1046 | ≥ 10 ports refused or unanswered on one host | Firewall logs; Defender for Endpoint on onboarded hosts (partial) |
| [`host_discovery_sweep`](../../detections/host_discovery_sweep.yaml) | Low | T1018 | ICMP echo to ≥ 3 hosts (lab threshold; raise it for real networks) | Firewall logs that record ICMP; Defender for Endpoint does not |
| [`kerberos_user_enumeration`](../../detections/kerberos_user_enumeration.yaml) | Medium | T1087.002 | Kerberos AS requests for ≥ 5 distinct names from one source | DC events 4768/4771; Defender for Identity alerts on it too |
| [`smb_null_session`](../../detections/smb_null_session.yaml) | Medium | T1135 | SMB logon without a password (Samba auth audit) | Samba's audit log; on Windows file servers, Defender for Identity's SMB reconnaissance alert |
| [`ldap_simple_bind`](../../detections/ldap_simple_bind.yaml) | Low | T1069.002, T1087.002 | A named account logged on over an LDAP simple bind (Samba auth audit) | Defender for Identity on Windows domain controllers; see the [hunting query](../../detections/hunting/ad_recon_ldap_queries.kql) |
| [`dns_zone_transfer`](../../detections/dns_zone_transfer.yaml) | Medium | T1590.002 | An AXFR or IXFR request from a host that is not a known secondary | Windows DNS server logs; Defender for Identity alerts on it too |
| [`ad_srv_record_enumeration`](../../detections/ad_srv_record_enumeration.yaml) | Medium | T1018 | ≥ 8 distinct SRV lookups from one source, including DC locator records | Windows DNS server logs |
| [`reverse_dns_sweep`](../../detections/reverse_dns_sweep.yaml) | Low | T1590.002 | PTR queries for ≥ 8 distinct addresses within 5 minutes (lab threshold) | Windows DNS server logs |
| [`ssh_fingerprinting`](../../detections/ssh_fingerprinting.yaml) | Medium | T1046, T1595.002 | ≥ 3 SSH handshakes that failed before login | sshd's own log via Syslog |
| [`ai_agent_recon_burst`](../../detections/ai_agent_recon_burst.yaml) | High | T1595, T1046, T1018 | ≥ 3 different recon techniques from one source within the query period | Any of the sources above |

**Sensor set (optional)**

| Rule | Severity | ATT&CK | Fires on | Without a sensor: decoy advice |
|---|---|---|---|---|
| [`udp_port_scan`](../../detections/sensor/udp_port_scan.yaml) | Medium | T1046 | UDP to ≥ 5 distinct ports on one host | A decoy host on an unused address |
| [`rpc_endpoint_enum`](../../detections/sensor/rpc_endpoint_enum.yaml) | Low | T1046 | ≥ 3 endpoint mapper lookups (`ept_lookup`) from one source | A decoy host on an unused address |
| [`ldap_anonymous_rootdse`](../../detections/sensor/ldap_anonymous_rootdse.yaml) | Low | T1018 | A RootDSE read over TCP: how recon tools find the domain; Windows clients use a UDP LDAP ping | A Defender for Identity honeytoken account |
| [`password_policy_discovery`](../../detections/sensor/password_policy_discovery.yaml) | Low | T1201 | The domain password policy read over SAMR | A Defender for Identity honeytoken account |
| [`domain_trust_enum`](../../detections/sensor/domain_trust_enum.yaml) | Low | T1482 | Trusts listed over Netlogon, or an LDAP search for trustedDomain objects | A honeytoken account or decoy AD object |
| [`nfs_export_enumeration`](../../detections/sensor/nfs_export_enumeration.yaml) | Low | T1135 | A mount daemon asked for its export list | A decoy NFS export that alerts on mount |
| [`snmp_default_community`](../../detections/sensor/snmp_default_community.yaml) | Medium | T1602.001 | An SNMP agent answered the community `public` or `private` | A decoy SNMP device that alerts on any community |
| [`smtp_address_probing`](../../detections/sensor/smtp_address_probing.yaml) | Medium | T1589.002 | ≥ 10 recipients tried in one SMTP session without a message being sent | A monitored honey mail address |
| [`web_sensitive_file_probe`](../../detections/sensor/web_sensitive_file_probe.yaml) | Medium | T1595.003 | Any request for `/.env`, `/.git/HEAD`, `/server-status`… | A canary file on the web server |
| [`web_content_discovery`](../../detections/sensor/web_content_discovery.yaml) | Low | T1595.003 | 4xx answers for ≥ 5 distinct paths on one server | A canary file on the web server |
| [`wordpress_enumeration`](../../detections/sensor/wordpress_enumeration.yaml) | Medium | T1595.002, T1589.003 | ≥ 5 plugin or theme paths, or ≥ 3 author pages, probed on one site | A canary plugin path or author page |
| [`adcs_endpoint_discovery`](../../detections/sensor/adcs_endpoint_discovery.yaml) | Low | T1046 | Any request for `/certsrv/`, the AD CS web enrollment pages | Remove the pages, or a canary path |

The web rules work with any web server log that reaches Sentinel through ASIM (IIS, Nginx,
Apache); they are in the sensor set because an endpoint-heavy Sentinel often does not collect
those logs.

Some actions have no rule of their own, and the report says why:

- **No network trace:** `passive_discovery` sends nothing; `tls_cert_inspect` is an ordinary
  TLS handshake; an ARP sweep stays on the link.
- **Covered by a broader rule:** `cldap_ping` is what every Windows client does to find a DC,
  so a rule would only be noise; its technique (T1018) is claimed by the RootDSE and sweep
  rules. `db_fingerprint`, `rdp_fingerprint`, `vpn_ike_fingerprint`, `container_api_probe`,
  `rsync_module_list` and `tftp_probe` have no target in the practice lab, so no rule could be
  tested; their techniques count under the port scan rules.
- **IPv6:** Dolos's own sensor records IPv4 only, so it does not see `ipv6_discovery`.

Thresholds are tuned for the practice lab. Each rule has its threshold as a `let` at the top
of the query; tune it to your own network before you deploy the rule.

## How the rules read your logs (ASIM)

ASIM (the Advanced Security Information Model) is Sentinel's common schema for logs. For each
kind of event, such as a network connection, a DNS query or a logon, Sentinel ships a parser:
a function that reads every source in your workspace that delivers that kind of event and
returns them with the same column names. The rules call those functions and never a table, so
one rule sees every source you have for that schema:

| Parser | What it holds | Sources in an endpoint-heavy Sentinel |
|---|---|---|
| `_Im_NetworkSession()` | Network connections | Defender for Endpoint (`DeviceNetworkEvents`), Windows Firewall, network firewalls, sshd via Syslog |
| `_Im_Dns()` | DNS queries and answers | Windows DNS server (DNS logs through the Azure Monitor Agent) |
| `_Im_Authentication()` | Logons | Windows security events (`SecurityEvent`, `WindowsEvent`) from DCs and servers, Linux logons via Syslog |
| `_Im_WebSession()` | Web requests | IIS, Nginx and Apache logs, web application firewalls |

To check whether a parser has data in your workspace, run it in Logs, for example
`_Im_Dns | take 10`. No rows means no rule in that schema can fire, whatever its threshold.

Defender for Identity does not feed these parsers: it raises its own alerts (for example
"Account enumeration reconnaissance"). [`pta compare`](siem-matching.md) counts
those alerts as detections for the techniques they cover.

The practice lab does the same thing on a small scale. Its network sensor (Zeek) and its servers
write logs, Dolos turns them into the four ASIM tables, and a local Kusto emulator gets a function
with each parser's name that reads those tables. The rules run there unchanged, which is how they
are checked before you import them.

## Where no log source can see it: deception

Some recon leaves nothing in the logs an endpoint-heavy Sentinel collects: an SNMP query to a
switch, an NFS export list, a probe of a web page. A network sensor sees it, but most
organizations do not run one everywhere. A decoy works without one: nothing legitimate ever
touches it, so any touch is a signal, and it needs no threshold to tune.

For every technique the run executed and no source could see, the report and `pta compare`
name a concrete decoy, for example:

- a decoy host on an unused address, for scans and sweeps;
- a Defender for Identity honeytoken account, for account, policy and trust enumeration;
- a decoy file share or NFS export that alerts on access;
- a decoy SNMP device that alerts when a community string is used;
- a canary file or path on the web server (a fake backup, `.env` or admin page);
- a monitored honey mail address.

Dolos only gives this advice. It deploys no decoy and changes nothing in your network.

## In your own Sentinel

Import the YAML files in [`detections/`](../../detections) as scheduled analytics rules. Add the
ones in [`detections/sensor/`](../../detections/sensor) only if you have the source they name. Then
check the following:

- **Run each query in Logs first.** A rule can only fire on data your workspace actually has,
  and the parsers fill the fields only as well as each source delivers them. For example,
  `tcp_port_scan` needs refused or unanswered connections (`EventResultDetails` `Reset` /
  `Timeout`); not every firewall logs those, and Defender for Endpoint records connections
  only on onboarded hosts.
- **Rules that need a specific source:** `ssh_fingerprinting` needs sshd's own log;
  `smb_null_session` needs Samba's authentication audit. For a Windows file server, an
  anonymous logon shows up as event 4624; Dolos ships no rule for that, because Windows logs
  many legitimate anonymous logons. Defender for Identity's SMB reconnaissance alert covers it.
- **Tune the thresholds** to your network: in a real environment, `host_discovery_sweep`'s
  three hosts is far too low.

## Sigma: the rules for any SIEM

[`detections/sigma/`](../../detections/sigma) holds [Sigma](https://sigmahq.io/) versions of the
seventeen rules that translate well, with the same split: the sensor set's versions are in
[`detections/sigma/sensor/`](../../detections/sigma/sensor). Sigma is an open rule format that converters such as
[`sigma-cli`](https://github.com/SigmaHQ/sigma-cli) turn into Splunk SPL, Elastic queries,
QRadar AQL, KQL and more:

```bash
sigma convert -t splunk -p splunk_windows detections/sigma/tcp_port_scan.yml
```

The counting rules (10 ports, 5 names, 3 hosts) are Sigma *correlation* rules (`value_count`,
or `event_count` for the endpoint mapper lookups): a building-block rule that matches single
events, and a correlation that counts them per source within 15 minutes (5 for the PTR sweep). Not every converter supports correlations. The tests convert every
rule with pySigma:

- **Splunk:** all seventeen convert, the counts included (`stats dc(id.resp_p) ... | search
  value_count >= 10`).
- **Kusto (Sentinel, Defender):** the backend has no correlation support, so only the eight
  single-event rules convert. In Sentinel, use the KQL rules in [`detections/`](../../detections)
  instead; they are the tested originals.

The rules use the raw field names of their log source (Zeek's `id.orig_h`, the W3C
`cs-uri-stem` of a web server log). If your SIEM stores them under other names, convert with
the processing pipeline for your data (`-p` in `sigma convert`).

Each Sigma rule names its Sentinel rule under `related`, with the same title, ATT&CK tags and
level. The tests run every Sigma rule over the same raw lab logs as the Sentinel rules (Zeek
logs, and the web server log in Sigma's `webserver` field names) and check that each reaches
the same verdict. They also check that the correlations stay quiet below their threshold.
Four rules have no Sigma version: `ssh_fingerprinting` and `smb_null_session` read logs that
Sigma has no standard log source for (sshd's text log, Samba's audit),
`ai_agent_recon_burst` combines eight techniques, more than a Sigma correlation can express,
and `smtp_address_probing` counts the recipients inside one log line, which Sigma cannot.
`nfs_export_enumeration` reads `rpc.log`, which only exists with the Dolos Zeek script.
`ad_srv_record_enumeration` is broader in Sigma: a correlation counts one field, so it drops
the Sentinel rule's second condition (two DC locator records).

## Checking the rules yourself

This is for whoever builds or changes the rules. A run on your own network does not do it, and
its report does not show it: there the question is what [your own SIEM](siem-matching.md) saw.

`pta evaluate` runs the rules on what the sensors recorded and adds the result to the report as
an appendix. It tells you whether those rules work against this behaviour before you import them.
It needs a Kusto engine. The practice lab has one (`make lab-load`, then `make lab-evaluate`). In
`deploy/` it is off by default; starting it accepts Microsoft's EULA for the emulator:

```bash
docker compose --profile rules up -d kusto     # 4.7 GB image, about 800 MB of memory
./dolos pta load-kusto --sources field --log-dir out/field
./dolos pta evaluate --out out/rules     # next to the run's own report, not over it
```

Seeing something and alerting on it are different, and need different work. For every step
the cage ran, Dolos searches the loaded telemetry for rows from its own address to that step's
targets while the step ran, and notes which log source recorded it (for Dolos's own sensor
the log it wrote, such as "Zeek conn" or "Zeek dce_rpc"; for a server, its product, such as
"Samba"). The section "When each step showed up in the logs" lists per step which sources
recorded it, how many rows, and how long after the step started the first row was stamped. Each technique no rule caught then gets one of three gaps:

- **not visible:** no source recorded it. Collect one: the report names the sources the
  shipped rules for that technique read, and, where an endpoint-heavy Sentinel has no such
  source, a [decoy](#where-no-log-source-can-see-it-deception) that would catch it instead.
- **no rule:** a source recorded it, but no rule names the technique. Write one, on the
  source that saw it.
- **rule did not fire:** recorded, and a rule names it, but it stayed silent. Tune it: the
  threshold is a `let` at the top of its query.

Passive listening sends nothing, so nothing can record it; a certificate read is recorded but
looks like any client. Steps that overlap in time can be credited with each other's traffic
to the same target; the planner runs one step at a time, so that rarely matters.

`pta evaluate` (or `make lab-evaluate`) runs every rule against the data in Kusto and writes
`out/report.md` and `out/report.json`:

- **per rule:** fires or does not fire, with the matching rows, and which Sentinel source can
  carry it, or that it belongs to the sensor set;
- **per technique the run executed**, taken from the cage's audit log: detected, or **blind
  spot** when no rule that names that technique fired. A rule only counts for a technique it
  names exactly: a broad rule claiming T1595 does not hide a gap in T1595.002.
- **no telemetry** instead of a blind spot when every rule for a technique lacked its data:
  each rule lists its sources under `requiredDataConnectors` (connectorId = the ASIM product:
  Zeek, Nginx, OpenSSH, Samba), and the evaluator checks which of them delivered rows.
- **no network trace** for a technique that only `passive_discovery` (sends nothing) or
  `tls_cert_inspect` (an ordinary TLS handshake) executed: there is nothing for a rule to see.

## At what pace the rules go blind

A counting rule fires when enough events fall inside its window: `tcp_port_scan` needs 10
ports on one host within 15 minutes. An intruder who leaves more than the window divided by
the threshold minus one between events never fills a window, however long the recon goes on:
for `tcp_port_scan` that is one port every 100 seconds or slower. Dolos reads the threshold
(the first `let Min… = N` in the query) and the window (`bin(TimeGenerated, …)`, otherwise the
rule's query period) from each rule, and works out that pace. A rule without a count, such as
a zone transfer, fires on one event, so pace makes no difference to it.

It then puts the pace this run actually had next to it: the time between the log rows that
the rule's steps left (from the first to the last row of each step, divided by the rows).
The verdict is **fires at this pace**, **close to the edge** (within a factor of two),
**blind at this pace**, or **not measured** when the run left no rows for that rule's
techniques. For a rule that is blind or close to the edge the report advises a lower
threshold or a longer window, and where an attacker can always stay below a threshold, a
[decoy](#where-no-log-source-can-see-it-deception), which needs none.

The measured pace is an approximation: it spans a whole step's rows, while a rule counts per
host or per name. Run a `slow` or `crawl` pace to see your rules go quiet in practice.
