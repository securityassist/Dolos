# Matching a run with your SIEM

After a run in your own network, the useful question is not "did the Dolos rules fire",
but "what did my SOC see of what the AI did?". That covers every rule and product, including
your own rules and your EDR. Dolos answers that in three steps, and nothing is sent anywhere:

1. **The query.** After every run, Dolos writes three queries next to the audit log:
   `out/sentinel_query.kql` (Microsoft Sentinel), `out/splunk_query.spl` (Splunk Enterprise
   Security notables) and `out/elastic_query.esql` (Elastic Security alerts). You can also
   run `pta siem-query --siem sentinel|splunk|elastic`. Each query finds every alert in the
   run's time window that names the Dolos host's IP. The run records that IP itself: the
   address the host sends from towards the scope, which is what your sensors see. The
   Sentinel query also searches for the run's [log marker](log-marker.md) and returns its
   rows as kind `marker`. `out/marker_search.kql` is the same search on its own.
2. **The export.** Run the query in your SIEM and export the result as CSV (or JSON).
3. **The comparison.** `pta compare export.csv` (or `./dolos compare export.csv`) puts those
   alerts next to what the run executed and writes `out/compare.md` and `out/compare.json`.
   It takes more than one file where your SIEM needs two queries (see
   [Measuring the chain](#measuring-the-chain)):

```
run 9d9fd7dac364: 27 steps, 4 alerts on the Dolos host
  T1018       DETECTED  Dolos - ICMP host discovery sweep  (executed by ping_sweep, dns_srv_lookup)
  T1046       DETECTED  Dolos - TCP port scan against a single host  (executed by port_scan, ...)
  T1087.002   DETECTED  Dolos - Kerberos username enumeration (AS-REQ sweep)  (executed by ...)
  T1135       MISSED    -  (executed by smb_list_shares, smb_enum)
  T1595.002   MISSED    -  (executed by nse_safe, web_fingerprint)
  T1595.003   MISSED    -  (executed by web_content_scan, http_probe)
  1 alert(s) fit no step: see the report
```

`pta compare` recognizes the export columns of Sentinel, Splunk notables and Elastic Security
alerts, in CSV, JSON, newline-delimited JSON and the result formats of the Azure Logs API,
ES|QL and Elasticsearch. Any other SIEM works too: export your alerts with a time, a name and
(ideally) the ATT&CK techniques, and name the columns:

```bash
pta compare offenses.csv --map start=StartTime name=Offense techniques=Tags
```

An alert belongs to a step when it names that step's ATT&CK technique (or its parent: many
alerts carry only `T1087` for a `T1087.002` step) and its time window covers the step. A
sibling does not count: an alert for `T1595.003` is no detection of a `T1595.002` step. The
query already keeps only alerts that name the Dolos host. Exports rarely say which target an
alert was about, so the target is not compared: two steps of the same technique at the same
time can share one alert. Imported
Dolos rules are recognized by name, so their techniques are known even when the alert omits
them, and so are Defender for Identity's reconnaissance alerts (such as "Account enumeration
reconnaissance" or "Network-mapping reconnaissance (DNS)"): they count as detections for the
techniques they cover. **Missed** means the run did this and no alert covers it: a blind spot in your SOC. For
each, `compare.md` first says what the export's telemetry shows around its steps:

1. *log rows seen, no alert: check the rule.* The log source reaches your SIEM, so a rule is
   missing or does not match.
2. *no log rows seen: check log collection.* Nothing from the Dolos host arrived around the
   step. Fix the source, its forwarding or its table before you write a rule.
3. *cannot tell: no telemetry in the export.* The export has only alerts. Use the Sentinel
   query (alerts and telemetry in one result), or give Elastic's second export too.

It then says what to do. With the run's own `out/report.json` next to it, it knows
whether Dolos's sensor recorded the step: then the source exists and has to reach your SIEM,
or a rule is missing there (and it names the shipped Dolos rule to import, from the sensor
set only if you have that source). Where no source can see it, it names a decoy. Alerts
that name the Dolos IP but no matching technique are listed separately for you to check by hand.
They never count as a detection. Nor do alerts that began after the log marker went out: they
are listed apart, so the marker can never count as a detection.

**The log marker in `compare.md`.** When the export has marker rows, `compare.md` lists the
tables that received the marker. Each one shows that log source reaches your SIEM. A web marker
says nothing about SMB, LDAP or Windows logs, and a table without it is a hint, not proof.
Never allowlist the marker: see [The log marker](log-marker.md).

If the host sits behind NAT, or the run predates this feature, give the address your SIEM sees
with `pta siem-query --source-ip <IP>`. The Sentinel query is tested against tables shaped like
Sentinel's in the Kusto emulator; the Splunk and Elastic queries use the standard fields of
Enterprise Security and Elastic Security, but have not been run against a live instance yet.

## Measuring the chain

A detection is the end of a chain: the step happens, a source logs it, the SIEM ingests the
row, a rule runs and raises an alert. Each link takes time, and a slow link can matter as much
as a missing rule. The same queries also measure the chain, and `compare.md` gets a section
"The chain, step by step":

| Link | What it measures | Where it comes from |
|---|---|---|
| **Logged after** | The first row in your SIEM that names the Dolos host, after the step started | `TimeGenerated` (Sentinel), `_time` (Splunk), `@timestamp` (Elastic) |
| **Ingested after** | How long the SIEM took to store that row | `ingestion_time()` (Sentinel), `_indextime` (Splunk), `event.ingested` (Elastic) |
| **Alerted after** | The first alert tied to the step, after the step ended | the alert's creation time (`AlertCreatedUtc` in Sentinel), and the incident's |

At the top it gives the median and the worst of each. It reports the numbers only: what is
fast enough is yours to decide.

- **Sentinel:** the query in `out/sentinel_query.kql` returns alerts and telemetry in one
  result (`Kind` says which). The telemetry part counts the raw tables that carry the Dolos
  host's address (`DeviceNetworkEvents`, `SecurityEvent`, `WindowsEvent`, `Syslog`,
  `CommonSecurityLog`, `W3CIISLog` and the ASIM tables) per table and minute. One export is
  enough.
- **Splunk:** the search appends the telemetry to the notables. One export is enough.
- **Elastic:** run the second ES|QL query at the bottom of `out/elastic_query.esql` as well,
  and give both exports: `pta compare alerts.csv telemetry.csv`.
- An export without these columns still compares; the chain then shows what it has.

The practice lab cannot measure ingestion: Dolos loads its own telemetry into the local Kusto
engine after the run, not while it happens. The report's section "When each step showed up in
the logs" gives only how long after a step its first row was stamped. Ingestion delay is
measured in your SIEM.
