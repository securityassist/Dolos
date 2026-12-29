# Changelog

All notable changes to Dolos. The format follows [Keep a Changelog](https://keepachangelog.com/),
and versions follow [Semantic Versioning](https://semver.org/): from 1.0.0 on, a change that
breaks existing configs or the action registry's behaviour needs a new major version.
Security fixes are marked **Security**.

## [Unreleased]

### Added

- **A lab the agent was never tuned on**: `make lab-unseen`, with FTP, rsync, NFS, a search database, a
  crane controller and six services behind a firewall. On 4 CPU cores without a GPU, `qwen3.5:9b`
  found 67 to 75% of it and the fixed rules 40 to 60%. The README now shows these results with the
  hardware. See [Practice lab](docs/practice-lab.md#the-results-on-the-unseen-lab).
- **AMD GPUs.** `./dolos` gives the model an AMD card, or a large built-in AMD GPU that
  shares the machine's memory, by itself, and bases its model advice on that GPU's memory. Not tested on real hardware yet.
  See [Choosing a model](docs/llm-planner.md#choosing-a-model).
- **A new design for the dashboard and the HTML report.** Red is the intruder, blue the defence. A
  network map with open ports, routes and decoys on the hosts, and the addresses that were only
  named; a time line of how many log rows each step left; a two-sided *Seen or missed*; routes,
  fix list and decoys. Light by default, with a button for dark. It replaces the attack graph,
  the attacker's route, the tool timeline and the hunt table on the page; `report.md` still has
  the routes and the hunt table. See [The dashboard](docs/features/dashboard.md).
- **One odd host no longer costs the model its run.** `web_fingerprint` tries the other scheme
  (http or https) when the first gives no answer, and later steps use the one that worked. A
  step the model repeats is off its list for the next question. A model that gets stuck during
  recon goes on to the leads; the script takes over only if it gets stuck there too.
- **The report as one HTML file**: `out/report.html`, written next to `report.md`, with the
  dashboard's network map, time line, SOC table, routes and fix list. It opens
  without Dolos, loads nothing from elsewhere, and prints on a light page (or to PDF).
  **Download report** in the dashboard saves the same file. `dolos compare` updates it.
- **Service accounts as a route to close.** After an assumed-breach run, accounts with a service
  principal name are a route of their own (Kerberoasting, high impact) in the work list and the
  attack graph, with an action per account. Dolos still requests no ticket.

- **What your SOC should have seen**: one table in the report and the dashboard, a row per
  technique the run executed. In plain words what Dolos did, whether it was on the network,
  whether your SIEM saw it and what to do, with what was missed on top. It replaces the ATT&CK
  matrix and the separate tables; the technique numbers stay as labels.
- A bar with the report's sections next to the logo. It stays in view.
- **`make lab-firewall`**: a practice scenario with a second segment behind a firewall. A sweep
  finds it empty; only a page title in the office names the way in. The agent scorecard now also
  counts the leads that were followed.

- **Fuller standing instructions for the model**: what to always check on any network, how to
  read a result for other systems it names, examples of how to think, and what to be sharp on. They are general: nothing in
  them comes from a practice lab. See [Local LLM planner](docs/llm-planner.md#the-models-instructions).

- **Measured results** in the README: the local model against the fixed rules in the company lab,
  three runs each. The results of older versions and labs are gone from the documentation.
- **`make lab-company`**: a practice scenario of one complete small company, with a domain and a
  server segment behind a firewall. Page titles, a share name, a certificate, a DNS zone and SNMP
  each name a service that no sweep finds.
- **The model's run has two parts**: recon goes broad, then the model reads its results for what
  they name and follows those leads. The leads are the model's own; Dolos drops impossible ones and
  crosses off what was checked. See
  [Recon first, then the leads](docs/llm-planner.md#recon-first-then-the-leads).
- **`pta replay-recon`** repeats the recon of an earlier lab run without the model, so that a change
  to the second part is tested in minutes. **`pta eval-moments`** tests the model's next step in ten
  invented situations, without a network.

### Changed

- **A new demo in the README**: a real run of the local model in the new dashboard.
  `lab/record_demo.py` now plays back a saved lab run, so it needs no running lab.
- **Dolos is now called Dolos Recon**, and the repository is `securityassist/Dolos-Recon`. Only the name
  changes: the `./dolos` command, the settings, the containers, the image name and the log marker stay
  the same. An existing install needs no change: GitHub forwards the old address.
- **A run no longer needs the Kusto emulator.** Dolos reads its sensor's logs directly, which
  saves a 4.7 GB image and about 800 MB of memory, and a report no longer fails when Kusto is
  down. `./dolos up` does not start it any more and says how to remove one that still runs.
- **The report no longer runs Dolos's own detection rules** on your network: whether those fire
  says nothing about your SOC. The practice lab and `pta evaluate` still check them, and
  `dolos compare` still names the rule to import for what your SIEM missed.
- Decoy places are ranked by what your SIEM missed; before `dolos compare` by how much they catch
  and how early the intruder came.
- `sink: sensor` is the new name of `sink: kusto`. The old name keeps working.
- The model's message per step is about 40% shorter, with the same facts. On a CPU, reading it took
  most of the time of a step.
- What is still open, as shown to the model, is now only what was never covered: networks not
  swept and hosts not port-scanned. A line that asked for software versions is gone: it outweighed
  the instructions.
- A result tells the model what was checked: "nothing open" names the ports a scan looked at, and
  a web server that gave no response over https says whether http was tried. The instructions say
  how to follow a lead with a port and one without; a lead with a port is always the next step.
- A port scan without a target is refused with a message that says so.
- A port scan or UDP scan with both `ports` and `top_ports` is no longer refused: `ports` wins. A repeated
  version scan of software that is already identified goes back to the model.
- The page titles a run read stay in what the model knows, like shares and users already did, and
  the model sees the results of its whole run (up to 40 steps) instead of the last 15.

### Fixed

- `rsync_module_list` shows the modules of rsync 3.2 and later. It used nmap's own script, which stops
  at the greeting of those versions, so Dolos reported no modules there. Dolos now ships its own
  script, which also leaves out the server's welcome message.
- **Security**: a UDP scan could reach a printer or controller before its port scan had shown what
  it was. The cage now refuses a UDP scan until a port scan of that host has finished.
- `make lab-company` stopped before the run: it named a service that does not exist.
- A web server that answered on neither http nor https counted as looked at after one of the two.
- "https was not tried" was also said of a port that no scan had seen open.
- An unusual port with a guessed service name (8081 is "blackice-icecap" to nmap) now gets a look
  at its web page instead of a banner.
- The fix list no longer tells you to turn off UPnP on a Windows server: port 49152 is RPC there.
- A step that only showed up in logon logs (Kerberos, Samba) counted as not recorded.
- On a narrow screen the dashboard was wider than the screen.
- The model now sees the addresses in a DNS zone transfer, the IP addresses in a certificate and
  the networks SNMP names. Dolos had read them, but showed the model only the names.
- The agent scorecard no longer calls a domain guessed that `cldap_ping` had just revealed.
- `make lab-down` also stops the containers of the realistic and segments scenarios.
- The dashboard kept a run that ended on its time limit at *Follow-ups*, in red, although its
  report was there. It now shows every phase as done; the reason the run ended stays next to it.
- A step has the same number everywhere in the report: a refused step now counts in every table.
- The assumed-breach section no longer calls an empty group "none readable".
- The network map calls a domain controller that also serves DNS a domain controller, not a router.
- A long label in the attack graph no longer disappears behind the Dolos box.

## [1.2.0] - 2026-12-27

### Upgrading from 1.1.0

- 1.1.0 has no `./dolos update` yet. With no run active, in the checkout: `git fetch --tags`,
  `git merge --ff-only v1.2.0`, then `cd deploy && ./dolos up`. After that, `./dolos update` does it.
- A config with `sink: sentinel` is refused: set `kusto` or `none`. The value never did anything.
- The log marker is on by default: at the end of a run it sends a few extra web and DNS requests.
  `log_marker: false` turns it off.
- An existing audit log is continued, with a note in it that it had no head file until now.

### Added

- `./dolos update`: move to the newest release, rebuild the image and re-validate the config in
  one step. It refuses while a run is active and keeps `config/` and `out/`. `--main` takes the
  latest unreleased code instead. With `DOLOS_IMAGE=ghcr` it pulls and verifies the signed release
  image, and refuses it when the checkout is not exactly that release. See
  [getting started](docs/getting-started.md#keeping-dolos-up-to-date).
- An opt-in assumed-breach mode, the single exception to "Dolos uses no credentials": given one
  ordinary account, Dolos reads Active Directory the way an intruder would after phishing a user.
  Two read-only actions in a separate registry, `ad_admins` (privileged-group members) and
  `ad_spn_accounts` (accounts with a service principal name), so the default set of 35 and its
  fingerprint are unchanged. Start it with `./dolos assumedbreach`; a plain run stays
  credential-free. Config block `assumed_breach`: the account, its password file, the domain, the
  domain controllers and their CA; production and test require `acknowledged: true`. The password
  only goes to those domain controllers, over TLS with a verified certificate, and never to a
  command line, the model, the audit log or the report. One refused logon ends its use. The log
  marker also sends one failed logon as a name that does not exist, over LDAP and SMB. See
  [assumed breach](docs/features/assumed-breach.md).
- A detection rule for it, `ldap_simple_bind` (22 rules now), and an untested hunting query for
  Defender for Identity, `detections/hunting/ad_recon_ldap_queries.kql`.
- A log marker: at the end of a run that ended on its own, Dolos sends one harmless, unique
  string (`dolos` plus the run's id) as one GET to at most 5 web servers and one non-recursive
  A query to at most 2 DNS servers it found, so the SOC can search its SIEM for it and see which
  logs arrive. A new registry action, `log_marker`, that the cage refuses from any planner and
  for any other value. It is not counted as a technique, step or score, and the report's rule
  pack runs on the telemetry from before it. `out/marker_search.kql` searches Sentinel for it,
  `sentinel_query.kql` returns marker rows per table, and `compare.md` shows them. Config key
  `log_marker` (default true).
- `compare.md` says for each missed technique whether the export shows log rows around its
  steps: check the rule, check log collection, or cannot tell.
- The dashboard's report card is laid out for the SOC and for IT: summary tiles with next steps
  for each; a network map of what sits where (segments, Dolos's position, hosts grouped by what
  they most likely are, open ports by risk, the proposed decoys); the attacker's route; an
  ATT&CK matrix with what recorded each technique, which rule fired and what your SIEM saw; a
  timeline in UTC of every tool's start and end with the agent's thinking time between; a SOC
  hunt table with the exact command per step; a fix list and the run's quality. A rule that
  fired on a technique the run did not execute is flagged as a likely false positive. Selecting
  a host or step highlights it everywhere. Built from `report.json`'s new `view` (from the audit
  log and the sensor), with the page's strict policy unchanged.
- The report's part 2 has *Find each step in your SIEM*: per step the UTC time, the duration,
  the technique, the command, the target and what Dolos's sensor logged.
- The report names the three places where a decoy pays off most (*Where to place a decoy*,
  part 2, and `decoys` in `report.json`): a host on an unused address, a share, a web path, a
  DNS record or a honeytoken account, only where the run went, never on a fragile or excluded
  host. Ranked by what the SOC missed (from `dolos compare`, else the rule pack), what each
  adds to the earlier picks, and how early the intruder came there. Advice only: Dolos places
  nothing.
- A new action, `vuln_scan`, that the agent can choose: nmap version detection on a host's
  open ports (the same packets as `service_detect`), after which the cage checks each version
  against a local copy of the CISA list of known exploited vulnerabilities. Every service gets
  one outcome with its reason: vulnerable, possibly vulnerable, unknown or no match. No
  vulnerability is probed or exploited.
- `dolos update-cve` fetches that list (CISA KEV plus the NVD's affected versions for those
  CVEs), after naming both URLs and asking; `--from` reads files you fetched yourself.
  `dolos up` and `dolos start` warn when it is missing or older than 30 days.
- The report has a section *Known exploited vulnerabilities* with a table per outcome, a
  summary line, and a new high-impact route for a vulnerable version. The host tables in the
  report and the dashboard note vulnerable and possibly vulnerable ports.
- The dashboard's report starts with an attack graph: Dolos, the hosts with a weakness (a
  known exploited CVE, a possibly vulnerable version or a misconfiguration) and what a route
  there gives, with the evidence and the fix a click away. Drawn as plain SVG from
  `graph` in `report.json`; the report has the same as text under *Routes at a glance*.
- A fourth practice-lab scenario, `realistic` (`make lab-realistic`, 10.66.2.33 to .42): a
  small office with mostly devices of no interest, a fragile printer, and leads that only
  reading a result gives (a page title naming another host's port outside nmap's top 1000, a
  chained second lead, a NAS whose front page names its administration port). Both planners
  get the same 30 steps. Tests check that every lead reaches the model and that the planner
  holds no knowledge of the lab. The README compares the scripted baseline, `qwen3.5:4b`,
  `qwen3.5:9b` and `ministral-3:8b` on it, three runs each; the model menu's notes give the measured coverage.
- The agent scorecard counts high-value facts named in advance in the facts file, whether
  fragile devices were left alone, and prints the facts file's sha256.
- `dolos init` asks whether the network is production or test (`--environment`).
  Production works as before, with office hours as the default scan window. The new
  `environment: test` keeps the authorization period but has no scan window, so runs may act
  at any hour, and allows nmap timing up to `-T4`.
- `llm.num_ctx` sets the model's context window (default 16384 tokens, was a fixed 8192).

### Changed

- `sink: sentinel` is refused. The Sentinel sink is planned, not built, so the config no
  longer accepts a value that does nothing.
- `docs/features/siem-matching.md` covers the log marker, `marker_search.kql` and what
  `compare.md` says per missed technique.
- New page `docs/after-your-first-run.md`: read the report, close routes, ask your SIEM, fix
  the gap and test again with the same seed.
- Every pace may run up to 12 hours. The pace sets how a run moves, no longer how long it may
  take; in production the scan window still ends a run. `./dolos init` proposes an hour per
  256 addresses in scope.
- The model's step budget grows on a big network: beyond 30 live hosts, by
  `llm.extra_steps_per_10_hosts` (default 2) per 10 hosts, up to `llm.step_cap` (default 120).
  Beyond 30 live hosts, the prompt lists hosts with nothing to show by address only, so it
  still fits the model's context. The getting started guide has a section on big networks.
- The README is a short front page. The rest of the documentation moved to `docs/`: a getting
  started guide, how Dolos works, the local LLM planner, the practice lab, production
  safeguards, and one page per feature under `docs/features/`, with an index in
  `docs/README.md`. A test checks every link and anchor in the README and the docs.
- `dolos init` asks whether the network is production or test first. Production keeps the
  default gateway out of reach as before; a test network now leaves it in scope, as it is one
  of an intruder's first targets. The scan window follows right after that question.
- The report is rebuilt around two questions: part 1, what an intruder learns (routes to
  close, a new table of every host with its maker and the software on each port, network
  segments), and part 2, whether your SOC saw it (the `dolos compare` result, or the three
  steps to get it). Dolos's own sensor is shown as a witness ("visible on the network"), not
  as a verdict. The checks of the shipped rule pack, their pace and the timeline move to an
  appendix; "Where your detection falls short" is now "Where the rule pack falls short".
- `dolos compare` fills in part 2 of the same run's report. The dashboard shows the report as
  its first card once a run has ended, in the same order.
- The audit log's `run_end` findings carry the software per port, the maker of the network
  card and whether the host was skipped.
- README: a demo GIF of the dashboard in Quick start, recorded from a scripted run in the
  practice lab (`lab/record_demo.py` re-records it); "Sovereign by design" moved up under
  "Why", and "Maturity and limitations" under "How it works".
- `./dolos` treats a GitHub CLI without `gh attestation` (before 2.49) as absent when it
  verifies the release image, instead of reporting a failed check.

### Fixed

- A port scan stopped at its time limit no longer counts as finished because the short
  fragile-port check after it did finish. Each scan is judged on its own, and the model is told
  which hosts were not scanned.
- A new run refuses to continue an audit log that does not match its head file. Before, it wrote a
  new head, and `verify-audit` then called a log with removed lines intact. A log without a head
  file (from an older version) is continued, with a permanent note in the log.
- verify-audit now sees an edited last line and lines cut off the end. The last line has no
  successor to carry its hash, so the documentation promised more than the chain could check.
  The audit log now keeps a head file with the record count and the last hash; verify-audit
  compares it and prints the head, to record outside the host.
- slow and crawl now hold for every action. Many actions had a fixed -T3 and no delay in their
  command line, the web wordlist scan stayed at 50 requests a second, and Kerberos user
  enumeration sent its names in a burst. The cage now applies the pace to those too. With the
  local model, the pause at crawl was only 40 to 200 seconds; it now waits out the pace's
  pause after the model has chosen.
- compare no longer counts an alert for a sibling technique as a detection. An alert for
  T1595.003 (wordlist scanning) counted for a T1595.002 step (vulnerability scanning) when the
  times overlapped, which could hide a blind spot. Only the same technique or its parent or
  child counts now.
- Internal addresses no longer leak through DNS. No nmap command used -n, so nmap looked up
  the name of every host it found through this host's resolver, which may be a public one; the
  lookups also added DNS noise to the measurement. The cage now adds -n to every nmap command.
  Only reverse_dns_sweep resolves, and only at the DNS server it names.
- The fragile-device guard now recognizes a PLC that answers only on Modbus (502), S7 (102) or
  EtherNet/IP (44818). These ports are not in nmap's top ports, so such a device got follow-
  ups. Every TCP port scan now also checks the fragile ports it would not cover, with the same
  targets, timing and delay.
- A port scan stopped at its time limit no longer counts as "no open ports". nmap writes each
  host when it is done, so the hosts it finished are kept, and the fragile-device guard reads
  them too. The other targets stay not port-scanned, and the report lists them as such instead
  of under "No open ports found on".
- Makers with non-ASCII names ("BSH Hausgeräte", full-width punctuation) are no longer mangled:
  nmap writes them byte by byte.
- The decoy section no longer says "three places" when the run gave fewer.
- A step the model chose after the time limit ran out no longer runs: the deadline is checked
  again once the model has answered.
- A sweep of a whole network that forgets the configured exclusions is no longer refused: the
  cage adds them (`exclude_added` in the audit log), so the step is not lost. It can only make
  the sweep smaller.
- The local model no longer falls back to the scripted planner after about ten steps when
  the prompt outgrows its context: the window is larger, and a prompt that still does not fit
  is asked again once with a shorter step history (`context_trimmed` in the audit log).
- The dashboard's full report nests indented list items under the item before them, instead
  of numbering them as items of their own.

## [1.1.0] - 2026-12-22

### Added

- Releases: each version tag publishes a GitHub Release with its CHANGELOG section and the
  image's SBOM (CycloneDX), and the image on GHCR (`ghcr.io/securityassist/dolos`), signed
  with cosign (keyless) and with attested build provenance. `DOLOS_IMAGE=ghcr ./dolos up`
  uses it after verifying it; building locally stays the default.
- CONTRIBUTING.md (with the boundary and the DCO sign-off, checked on every pull request),
  a Code of Conduct (Contributor Covenant 2.1), issue and pull request templates, and
  CITATION.cff.
- Fifteen read-only actions (33 in all): `passive_discovery` (reads back the host names
  in-scope devices announce on the link; sends nothing, keeps no user names; on by default),
  `reverse_dns_sweep` (only at a DNS server in scope), `cldap_ping`, `rpc_endpoint_enum`,
  `password_policy_discovery`, `domain_trust_enum`, `adcs_endpoint_discovery`,
  `tls_cert_inspect`, `db_fingerprint`, `rdp_fingerprint`, `vpn_ike_fingerprint`,
  `container_api_probe`, `rsync_module_list`, `tftp_probe` and `ipv6_discovery` (opt-in,
  answers only listed). `ping_sweep` gains probes `arp` for Dolos's own segment.
- Five detections, with Sigma versions: `password_policy_discovery` (T1201),
  `domain_trust_enum` (T1482), `rpc_endpoint_enum`, `reverse_dns_sweep` and
  `adcs_endpoint_discovery`, tested on lab telemetry. Zeek's `dce_rpc.log` is now normalized.
- The coverage verdict "no network trace" for techniques only passive listening or a plain TLS
  handshake executed: nothing for a rule to see, so no blind spot.
- Attack paths for AD CS web enrollment and for domain trusts; a measured password policy is
  evidence on the account path.
- `segments.passive`, `segments.ipv6` and `segments.interface`, asked by `dolos init`. With
  passive discovery on, the sensor filter also admits multicast and broadcast name packets.
- The report is a work list: it opens with the routes to close, by a fixed impact class
  (high, medium, low), with a concrete action per host, followed by where detection falls
  short. The evidence per route, segments, rules and the run's trace come after.
- Visibility apart from detection: for every step, the report says which log source recorded
  it. Each technique no rule caught gets a gap (not visible, no rule, rule did not fire) and
  what closes it. `pta compare` says the same for what your SIEM missed.
- Decoy advice where no log source can see a technique: the report's gaps and `pta compare`
  name a concrete canary or decoy (a decoy host, a Defender for Identity honeytoken account, a
  decoy share or SNMP device, a canary file on the web server). Dolos deploys none of them.
- `pta compare` counts Defender for Identity's reconnaissance alerts as detections for the
  techniques they cover, also when the export has no technique column.
- The rules table in the report and the dashboard says which Sentinel source can carry each
  rule ("In Sentinel").
- Every route cites maintained standards for its fix: the ATT&CK mitigations linked to its
  techniques, CIS Controls v8.1 safeguards by number, and for Windows the exact Group Policy
  setting or Microsoft guidance.
- The report opens with a summary: at most three routes to close first. The local model chooses
  the order and adds one sentence each; a sentence that names an address, name or number not in
  that route's findings is dropped. Without the model, the summary is the routes with the most
  impact.
- Pace: `pace: fast | normal | slow | crawl` in `scope.yaml`, `--pace` on `pta run` and
  `dolos start`, a question in `dolos init` and a choice in the dashboard. The cage enforces
  it on every scan: `slow` and `crawl` cap nmap at `-T2`, `crawl` adds `--scan-delay 120s` and
  at most 100 ports a scan. `slow` and `crawl` allow runs of up to 12 hours and actions of up
  to one and four hours; no action runs past the scan window or the run.
- The report works out per counting rule at which pace it goes blind (threshold and window
  from the query) and puts that next to the pace the run had: "At what pace your rules go
  blind", with advice and a decoy where a threshold can always be avoided.
- The report says per step which sources recorded it, how many rows, and how long after the
  step its first row was stamped ("When each step showed up in the logs").
- Explainable steps: the model names the goal of each step, the earlier steps it builds on
  (checked against the steps that ran) and what it expects; the report and the dashboard show
  them next to what the step returned, read by the rules. They are written to the audit log
  (`explain`).
- The chain: `pta compare` reports per step how long until the first log row, until
  ingestion and until the first alert, with the median and the worst. The Sentinel and Splunk
  queries return the telemetry in the same export; Elastic has a second query. `pta compare`
  and `dolos compare` take more than one export file.
- The dashboard shows the full report, rendered as text without HTML.

### Changed

- The report's planner line is followed by the run's pace.
- `--speed` is hidden; `--pace` replaces it for everyday use.
- The model no longer writes a free-text assessment at the end of a run: it can only order the
  routes the rules found. Reports of older runs still show their assessment, labelled as such.
- The rules come in two sets. `detections/` holds the 9 an endpoint-heavy Sentinel can feed
  (Defender for Endpoint, Defender for Identity, Windows and Linux logs); the 12 that need a
  network sensor or web server log of their own moved to `detections/sensor/` (Sigma
  versions to `detections/sigma/sensor/`). Rule ids are unchanged; the local evaluation still
  runs all 21.
- README: the intro leads with hardening, then detection; a section on maturity and
  limitations, one on how the rules read ASIM, and one on deception. Dolos's own network sensor
  is described as its own check, not as what the detections depend on.
- The local LLM agent drives every run: `dolos init` no longer asks for a planner and the
  dashboard has no planner menu. The scripted planner (no AI) is test infrastructure (the
  lab's fixed scenarios, CI, the scorecard) and the fallback when the model gets stuck.
  `make demo` uses the model; `PLANNER=scripted make demo` runs the fixed scenario.

- The dashboard is on while Dolos is up; `./dolos dashboard` shows its link, which stays the
  same until `./dolos dashboard --new-link`. It still listens on 127.0.0.1 only.
- One `port_scan` can cover up to 32 hosts (`targets`); the cage checks each one. The LLM
  agent must port-scan every live host before its first follow-up; if its step budget runs
  out first, the scripted planner scans the rest and the report says so.
- Waiting for approval no longer counts toward `max_duration_s`. A run waits up to
  `approval_wait_s` (default 8 hours); the scan window and the authorization still hold.
- The Zeek sensor runs as the owner of `deploy/`, not as root, with only the two capabilities
  packet capture needs on its binary (a small local image, `deploy/zeek/Dockerfile`).
- The scan results show the maker of a device on Dolos's own link, from the Ethernet address
  nmap already saw. The address itself stays in the audit log.

### Fixed

- The sensor stopped writing once `out/` belonged to the user instead of root: every rule
  then said "no telemetry" and nothing warned. `./dolos up` and `./dolos start` now check the
  sensor, also whether the host's address still matches its filter, and a report without any
  telemetry says so at the top.
- A host that was never port-scanned showed as "no open ports"; it now shows as
  "not port-scanned".
- A configured traceroute could be left out when the model asked for a sweep without it; the
  configuration now decides, and the report says traceroute ran only when it did.
- The segment overview split one LAN into two rows when some devices answered with a lowered
  TTL. A host whose Ethernet address was seen is on Dolos's own segment; the lowered TTL is
  listed as an observation. Observations no longer repeat the network name.
- Without any telemetry, "Coverage of what the run executed" listed actions of earlier runs;
  it now lists only this run's.

- `dolos init` checks first whether it can write its files. With files of another user in
  `config/` or `out/` it used to fail with a traceback after the last question; it now stops
  before the first one and shows the command that fixes it.
- A typo in `dolos init` costs one question, not the whole wizard: every answer is checked
  at once and asked again when it is not usable. Mistyping "yes" at the authorization
  question no longer ends the wizard; only "no" does.
- Port 88 alone no longer makes a host "like a domain controller": that takes Kerberos and
  LDAP both. A camera with its web server on port 88 sent the model looking for a domain.
- A service name that nmap only guessed from the port number shows with a question mark
  (`kerberos-sec?`), in the scan results and to the model, until version detection confirms it.
- The dashboard works through a tunnel that uses another local port (VS Code picks one when
  8765 is taken); it used to answer "unexpected Host header".
- `dolos init` says so when the chosen scan window is closed at that moment.

## [1.0.0] - 2026-12-20

The first public release.

### Added

- **The cage:** a closed registry of eighteen read-only actions with strict typed
  parameters, a scope limited to private IPv4 (no wider than /16) with exclusions, a binary
  allowlist, and a hash-chained audit log of every proposal.
- **Production safeguards:** `environment: production` by default; an authorization with
  reference and end date (at most 366 days) and a scan window are required, and the cage
  refuses every action outside them; nmap timing is capped at `-T3`; a host that shows a
  printer or industrial-control port is excluded for the rest of the run, in every
  environment; `dolos purge` deletes run output after `retention_days`.
- **Planners:** a scripted planner (no AI), and a local LLM agent through Ollama that chooses
  every step, with a scripted fallback. Cloud models are refused. `./dolos model` advises a
  model for the machine; qwen3.5:4b is the default.
- **The report:** the network segments Dolos could see from its position (traceroute only when
  the configuration turns it on), and possible attack paths, derived from the findings by
  fixed rules and never tested; a local model may say which to close first.
- **Reconnaissance:** host discovery over ICMP and TCP, TCP and UDP port scans, version
  detection, safe NSE scripts, web fingerprinting and content discovery, SMB shares and null
  sessions, anonymous LDAP, Kerberos user enumeration without passwords, DNS SRV lookups and
  zone transfers, SMTP user enumeration, NFS export lists, SNMP with the `public` community,
  and WordPress plugins, themes and authors.
- **Detections:** sixteen Microsoft Sentinel analytics rules on ASIM, twelve of them also as
  Sigma rules, tested against real telemetry from the practice lab; an evaluator that
  reports blind spots per ATT&CK technique; queries and a comparison for Sentinel, Splunk and
  Elastic (`dolos siem`, `dolos compare`).
- **Deployment:** `./dolos` with a setup wizard, background runs with an approval step and an
  emergency stop, and a local dashboard (127.0.0.1, token).
- **Practice lab:** web, SSH, SMB, a Samba AD domain controller, hidden services, a
  branch office with WordPress, mail, NFS, DNS and SNMP, and a second segment behind a
  filtering router; a scorecard against known facts.
- **Production documentation:** threat model, data protection (GDPR), runbook, client
  engagements, control mapping (NIS2, ISO/IEC 27001:2022, BIO, GDPR) and residual risks in
  `docs/production/`; this changelog and `SECURITY.md`.

### Security

- The field container runs unprivileged: no root, every capability dropped except
  `CAP_NET_RAW` on the nmap binary, read-only root filesystem.
- Images pinned by digest, Python dependencies installed from a hashed lockfile, tool
  binaries checked against SHA-256 or built from verified source, GitHub Actions pinned by
  commit; CI audits the lockfile, writes an SBOM and scans the image.
- Dolos's own Zeek sensor records only traffic to or from the Dolos host, so it never logs
  other users' connections. Run output is readable by its owner only.

[Unreleased]: https://github.com/securityassist/Dolos-Recon/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/securityassist/Dolos-Recon/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/securityassist/Dolos-Recon/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/securityassist/Dolos-Recon/releases/tag/v1.0.0
