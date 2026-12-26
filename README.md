<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dolos-banner-dark.png">
  <img src="assets/dolos-banner.png" alt="Dolos. Attack like red, defend like blue, think purple. AI-driven adversary emulation." width="820">
</picture>

**See the paths an AI attacker would take through your network, close the routes it flags, and reveal where your detection has to catch up. Read-only recon, fully local.**

[![CI](https://github.com/securityassist/Dolos/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/securityassist/Dolos/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-11283B?logo=python&logoColor=white)](pyproject.toml)
[![License](https://img.shields.io/badge/License-Apache--2.0-11283B)](LICENSE)
[![Read-only](https://img.shields.io/badge/Read--only-by%20design-2E7D32)](#how-the-boundary-is-enforced)
[![Sovereign](https://img.shields.io/badge/100%25%20local-sovereign-2E7D32)](#sovereign-by-design)
[![Detections](https://img.shields.io/badge/Detections-KQL%20%7C%20Sigma-0078D4)](#detections)
[![SIEM](https://img.shields.io/badge/SIEM-Sentinel%20%7C%20Splunk%20%7C%20Elastic-0078D4)](#matching-a-run-with-your-siem)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C62828)](src/pta/cage/actions.py)

Built by **[Security Assist](https://securityassist.nl/)** ·
[Purple Teaming](https://securityassist.nl/diensten/purple-teaming/) ·
[Contact](https://securityassist.nl/contact/)

</div>

---

> **Read-only by design.** Dolos discovers, scans and enumerates. It never exploits, never
> uses credentials, never moves laterally and never changes anything on a target. That boundary
> is enforced in code, not just promised here: see
> [How the boundary is enforced](#how-the-boundary-is-enforced).

Dolos behaves like an **AI-driven attacker** doing reconnaissance on **your own network**, and
turns what it finds into two things you can act on.

**First, it hardens.** Dolos maps the services and lateral paths an attacker would use to reach
your next host, so you can close the routes that should not be open and shrink your attack
surface. A path you remove is one you never have to detect.

**Then, it validates detection.** For the paths you cannot close, Dolos generates real telemetry
in your logs and ships the detections that should fire on it: KQL rules for Microsoft Sentinel,
and Sigma versions for other SIEMs. Where a detection does not fire, you have found a blind spot
before a real attacker does.

Harden what you can, detect the rest.

Built for production use under GDPR, NIS2, ISO 27001 and BIO: see the
[control mapping](docs/production/control-mapping.md) for which requirements Dolos supports,
how, and what remains your organization's responsibility.

## Contents

1. [Why](#why)
    - [Sovereign by design](#sovereign-by-design)
2. [The AI is in the driver's seat](#the-ai-is-in-the-drivers-seat)
3. [Quick start](#quick-start)
    - [Try it first: the demo](#try-it-first-the-demo)
    - [Just the CLI, no lab](#just-the-cli-no-lab)
4. [How it works](#how-it-works)
    - [How the boundary is enforced](#how-the-boundary-is-enforced)
    - [Maturity and limitations](#maturity-and-limitations)
5. [What a run does](#what-a-run-does)
    - [The `subnet_recon` scenario](#the-subnet_recon-scenario)
    - [Windows and Active Directory](#windows-and-active-directory)
    - [Beyond Windows: mail, files, WordPress, SNMP and DNS](#beyond-windows-mail-files-wordpress-snmp-and-dns)
    - [Pace: fast to low-and-slow](#pace-fast-to-low-and-slow)
6. [The report](#the-report)
    - [Where to place a decoy](#where-to-place-a-decoy)
    - [Known exploited vulnerabilities](#known-exploited-vulnerabilities)
    - [Network segments](#network-segments)
    - [Close these routes](#close-these-routes)
    - [Where the rule pack falls short](#where-the-rule-pack-falls-short)
    - [At what pace the rules go blind](#at-what-pace-the-rules-go-blind)
    - [Why the agent took each step](#why-the-agent-took-each-step)
7. [Detections](#detections)
    - [How the rules read your logs (ASIM)](#how-the-rules-read-your-logs-asim)
    - [Where no log source can see it: deception](#where-no-log-source-can-see-it-deception)
    - [In your own Sentinel](#in-your-own-sentinel)
    - [Sigma: the rules for any SIEM](#sigma-the-rules-for-any-siem)
    - [Matching a run with your SIEM](#matching-a-run-with-your-siem)
    - [The log marker](#the-log-marker)
    - [Measuring the chain](#measuring-the-chain)
8. [Deploy in your own network](#deploy-in-your-own-network)
    - [Following and approving a run](#following-and-approving-a-run)
    - [The dashboard](#the-dashboard)
    - [Production safeguards](#production-safeguards)
    - [Supply chain and container hardening](#supply-chain-and-container-hardening)
9. [Local LLM planner](#local-llm-planner)
    - [Choosing a model](#choosing-a-model)
    - [Good to know](#good-to-know)
10. [Practice lab](#practice-lab)
    - [Telemetry pipeline](#telemetry-pipeline)
11. [License](#license)

## Why

SOC teams have almost no real examples of AI-driven attacks to test their detections against.
Classic adversary-simulation tools fire fixed, recognizable test sequences. An AI agent behaves
differently: bursty, improvising, at machine speed with pauses while it "thinks". Dolos
produces that behaviour safely and repeatably, and gives you the detections with it.

### Sovereign by design

Dolos runs entirely on your own machine. By default, nothing about your network leaves it.

- **No cloud AI.** The [LLM planner](#local-llm-planner) is an open-weights model served by
  Ollama on your own machine; in the lab it has no route to the internet at all. The client
  refuses any model endpoint that is not this host, a private address or a container name. No
  prompt, scan result or log line is ever sent to an AI provider.
- **No cloud analytics.** Telemetry is normalized and queried in a local Kusto emulator.
- **Isolated lab.** The practice lab runs on a Docker `internal` network with no route to your
  LAN or the internet.
- **You decide what leaves.** The only outbound path planned is an optional Sentinel sink.
  It will be off unless you configure it, and it sends normalized telemetry to
  *your own* Sentinel workspace.

## The AI is in the driver's seat

A scanner or an attack script runs the list you gave it, in the same order every time. Dolos
gets a goal instead. A local AI model **chooses every next step itself, based on what the
previous steps found**: it sweeps the network, sees which hosts answer, scans those, and from
the services it finds works out what to look at next: a web server's pages, the file shares,
the domain controller and its users. A different network, or a different finding, leads to a
different path.

**The agent's objective** is the reconnaissance an intruder does before an attack, without
ever logging in. It works on these goals, roughly in this order:

1. Find the live hosts in the scope.
2. Find their open ports and identify the software behind them.
3. Find the identity infrastructure: is there an Active Directory domain, and which host is
   its domain controller?
4. Learn what each host exposes to anyone without credentials: web content, file shares,
   user names, domain records.
5. Work out which hosts an attacker would go after first, and why.

It decides itself which tool serves which goal, and when it has learned enough. For every
step it says which goal the step serves, which earlier steps it builds on and what it expects
to find; the report puts that next to what the step actually returned
([Why the agent took each step](#why-the-agent-took-each-step)). It ends by
putting the [routes to close](#close-these-routes) that the fixed rules found in order, with one
sentence each on why. It cannot add a fact: a sentence that names a host, name or number that
is not in that route's findings is dropped.

**Why that matters to a defender.** Real intruders work like that, and AI-driven ones
increasingly do. Their traffic does not follow a known tool's fixed sequence, so a detection
that only recognizes a scanner's fingerprint misses them. Dolos produces that adaptive
behaviour on purpose, so you can check whether your detections catch it.

**What keeps it safe.** The model cannot run anything itself. Every step it chooses goes
through a read-only [cage](#how-the-boundary-is-enforced), which refuses anything outside the
scope or the action list, and it all runs [on your own machine](#sovereign-by-design). If the
model gets stuck, a scripted planner (no AI) finishes the run, and the report says from which
step. Otherwise that scripted planner is test infrastructure: the practice lab's fixed
scenarios, CI and the scorecard.
→ [See exactly how the model drives, and how to start it](#local-llm-planner), or
[choose a model](#choosing-a-model).

## Quick start

The real use of Dolos: run it on a host **inside the network you want to test**, let the AI
work through that network, and see which of your detections fire.

**What you need:** one Linux host with [Docker](https://docs.docker.com/get-docker/) and the
Compose v2 plugin (the `docker compose` command, not the old `docker-compose`), reachable to the
subnet you are testing. Docker runs the moving parts as containers (Dolos itself, its own
network sensor, and the local Kusto (KQL) engine), so nothing else is installed on the host, and
nothing leaves it.

```bash
git clone https://github.com/securityassist/Dolos.git
cd Dolos/deploy
./dolos up        # build and start Dolos and the local Kusto engine
./dolos init      # wizard: scope, exclusions, and who authorized the test
./dolos start     # run in the background   (./dolos status to follow, ./dolos stop to abort)
./dolos approve   # continue past the scan results   (./dolos report for the detections)
```

Prefer a browser? `./dolos dashboard` gives you the same controls in a local web page, with
every step the AI takes and why:

<p align="center"><img src="assets/demo.gif" alt="The Dolos dashboard during a run: the configuration, the Start button, steps arriving with their reasons, the scan results waiting for approval, then the summary, the routes to close, the detection gaps and the full report" width="820"><br><sub>A scripted run in the practice lab, sped up.</sub></p>

`./dolos up` builds the image from this checkout. To use the signed release image instead,
see [Prebuilt and signed (optional)](#prebuilt-and-signed-optional).

The wizard proposes your own subnet as the scope and excludes the host for you, and in a
production network the gateway too; the run scans, shows what it found, waits for your `approve`, then runs its follow-ups. The full
reference (the approval flow, skipping hosts, and the web dashboard) is in
[Deploy in your own network](#deploy-in-your-own-network).

### Try it first: the demo

No network to point it at yet? `make demo` runs the **whole loop against a throwaway practice
network** in one command, so you can see what Dolos does before deploying it for real. It needs
only Docker (about 8 GB free disk, 4 GB RAM); no real network, no Azure tenant, no cloud AI.

```bash
git clone https://github.com/securityassist/Dolos.git && cd Dolos
make demo            # no make installed? run exactly: bash lab/demo.sh
```

It builds the containers (first run only, a few minutes), starts a fresh practice network, lets
the local model work through it inside the cage, normalizes the logs to Microsoft Sentinel's
ASIM schema, loads them into the local Kusto emulator, runs every detection, and writes
`out/report.md`. Download the model once first (`make lab-llm-pull`, 3.3 GB, the only step that
uses the internet). On a CPU without a GPU a run takes about half an hour;
`PLANNER=scripted make demo` runs the fixed test scenario without a model in about four
minutes, as CI does.

```text
[5/5] Running every detection against the telemetry
  FIRES   ad_srv_record_enumeration       1 rows  Dolos - DNS SRV record enumeration of an Active Directory domain
  FIRES   ai_agent_recon_burst            1 rows  Dolos - AI-agent recon burst (several recon techniques from one source)
  FIRES   host_discovery_sweep            1 rows  Dolos - ICMP host discovery sweep
  ...
coverage of executed techniques:
  T1018       DETECTED      by ad_srv_record_enumeration, ai_agent_recon_burst, host_discovery_sweep  (executed by dns_srv_lookup, ping_sweep)
  ...
```

`SEED=7 make demo` takes another path through the network, `SPEED=4` shortens the agent's
pauses, `KEEP=0` stops the lab afterwards.

```bash
make lab-llm-pull    # once: download the local model (3.3 GB); the only step that uses the internet
make demo
```

### Just the CLI, no lab

To inspect the cage itself without starting a network, install the `pta` CLI and run actions in
dry-run (they are validated and audited, but nothing is sent):

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                          # includes the cage-bypass test suite
pta actions                                     # the fixed registry and its fingerprint
pta exec config/scope.example.yaml port_scan '{"target": "10.66.2.10", "top_ports": 20}' --dry-run
pta exec config/scope.example.yaml port_scan '{"target": "8.8.8.8"}' --dry-run   # DENIED: scope
```

## How it works

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#11283B", "primaryTextColor": "#FFFFFF", "primaryBorderColor": "#11283B", "lineColor": "#5C7A99", "fontFamily": "monospace"}}}%%
flowchart LR
    P["Planner<br/>local LLM agent"] -->|proposes an action| C

    subgraph CAGE["The cage"]
        C["Action registry<br/>typed parameters"] --> S["Scope check<br/>binary allowlist"]
        S --> A[("Hash-chained<br/>audit log")]
    end

    subgraph LAB["Practice lab (internal network)"]
        T["Targets<br/>web · ssh · smb · dc"]
        Z["Network sensor"]
    end

    subgraph ANALYSIS["Analysis network (attacker cannot reach)"]
        N["ASIM<br/>normalizer"] --> K[("Kusto<br/>emulator")]
        K --> D["KQL detections"]
        D --> R["Report:<br/>fires / does not fire"]
    end

    S -->|read-only tools| T
    T -->|host logs| N
    Z -->|network logs| N

    classDef zone fill:#F4F7FA,stroke:#11283B,stroke-width:2px,color:#11283B
    class CAGE,LAB,ANALYSIS zone
```

1. **Plan.** A planner proposes the next reconnaissance step, based on what earlier steps
   found: the local LLM agent. (A scripted planner that imitates one finishes the run if the
   model gets stuck, and drives the lab's fixed test scenarios.)
2. **Cage.** The execution layer runs a proposal only if it names one of the read-only
   actions in a fixed registry, its parameters pass strict validation and every target is in
   scope. Every proposal, allowed or denied, is written to a hash-chained audit log.
3. **Telemetry.** The action hits real services in the practice lab (or your own network).
   Dolos's own network sensor and the targets' own logs record it, just as your sensors
   and endpoints would.
4. **Normalize.** The logs are mapped to Microsoft Sentinel's ASIM schemas and loaded into a
   local Kusto emulator, the same KQL engine Sentinel runs on.
5. **Detect.** The bundled KQL detections run against that data. The report says per rule
   whether it fired, and so where your blind spots are.

### How the boundary is enforced

The planner may *propose* anything. Only the execution layer can run something, and it
accepts a proposal only when all of these hold:

| Layer | What it guarantees |
|---|---|
| **Fixed action registry** ([`src/pta/cage/actions.py`](src/pta/cage/actions.py)) | A closed set of 35 actions: 34 read-only reconnaissance actions, `ping_sweep`, `port_scan`, `udp_scan`, `service_detect`, `vuln_scan`, `nse_safe`, `http_probe`, `smb_list_shares`, `dns_srv_lookup`, `dns_zone_transfer`, `web_fingerprint`, `web_content_scan`, `wordpress_enum`, `smb_enum`, `ldap_query`, `kerbrute_userenum`, `smtp_user_enum`, `nfs_list_exports`, `snmp_query`, `passive_discovery`, `reverse_dns_sweep`, `cldap_ping`, `rpc_endpoint_enum`, `password_policy_discovery`, `domain_trust_enum`, `adcs_endpoint_discovery`, `tls_cert_inspect`, `db_fingerprint`, `rdp_fingerprint`, `vpn_ike_fingerprint`, `container_api_probe`, `rsync_module_list`, `tftp_probe`, `ipv6_discovery`, and the [log marker](#the-log-marker) (`log_marker`), which no planner can choose. Nothing else exists; adding one is a code change, reviewed and fingerprinted. |
| **Strict typed parameters** | Every parameter is an IP literal, a bounded integer, or a value from a fixed list (e.g. named safe NSE scripts, fixed HTTP paths, the bundled word and user lists). The one name, a domain, must be a plain lowercase DNS name. The only SNMP community is `public`. No free-form string ever reaches a command line, and no shell is ever used. |
| **Scope check** | Every target must be inside the configured scope: private IPv4 only, no wider than /16, no hostnames. |
| **Binary allowlist** | The executor starts only the arsenal's pinned tools (`nmap`, `curl`, `smbclient`, `rpcclient`, `httpx`, `ffuf`, `ldapsearch`, `kerbrute`, `dig`), and the attacker image ships no others. |
| **Config cannot widen anything** | The config file can only narrow *where* the simulator looks. It has no field for tools or flags, and unknown keys are rejected. |
| **Hash-chained audit log** | Every proposal, allowed or denied, is logged with a timestamp. The log records the SHA-256 of the registry in force. Removing or editing a line breaks the chain (`pta verify-audit`). |

What the tool deliberately cannot do: send POST requests, run NSE scripts outside the
safe/discovery list, open an SMB share or read a file on it, try a password, bind to LDAP with
an account, obtain a Kerberos ticket, or touch an address outside your scope.

What it does that comes close, on purpose, because real intruders do it too:
`kerbrute_userenum` sends one Kerberos AS-REQ without pre-authentication per name from a
bundled list of 23, to tell existing user names from unknown ones; no password is sent, so no
account can lock out. `smb_list_shares` logs on with an empty password to list shares, and
`smb_enum` and `ldap_query` read users and groups over a null session or an anonymous LDAP
bind, where the server allows it. `smtp_user_enum` asks a mail server about 23 names
from a bundled list (VRFY, EXPN or RCPT TO) and never sends a message. `snmp_query` reads an
SNMP agent's system description and interfaces with the default community `public`, and
nothing else. `dns_zone_transfer` asks a DNS server for a copy of a zone, which a well
configured server refuses.

**Honest caveat:** even read-only reconnaissance is useful to an attacker. The risk is far
lower than with an exploitation tool, but it is not zero. Only run it against networks you are
authorized to test.

### Maturity and limitations

Dolos is a young project. Know what it is and what it is not before you rely on it:

- **Version 1.x, proven small.** It is tested in its own practice lab and on small real
  networks, not yet at enterprise scale. Expect to tune thresholds and timing.
- **Reconnaissance only.** No exploitation, no credentials, no code on a host. It tests whether
  you notice an intruder looking around, not whether your EDR catches malware or what an
  attacker does after logging in.
- **The local check is not your Sentinel.** Dolos evaluates its rules in a local Kusto emulator
  over its own telemetry. Whether your real SIEM catches the run is a separate check:
  [`pta compare`](#matching-a-run-with-your-siem).
- **Rule thresholds are starting points.** Several are set for the small lab; raise them for a
  real network.
- **Not every technique is visible to an endpoint-heavy Sentinel.** Defender for Endpoint sees
  network traffic only on onboarded hosts, so scans of printers, switches and unmanaged servers
  stay out of view. Twelve of the 21 rules need a network sensor or web server log of their
  own; where you have none, a [canary or decoy](#where-no-log-source-can-see-it-deception) is
  the better answer.
- **Dolos's own network sensor records IPv4 only.**
- **A small local model can make poor choices.** If it gets stuck, a scripted planner
  finishes the run and the report says so.

## What a run does

One scenario, `subnet_recon`, covers every network: it finds the hosts, then looks at each
service it finds. The sections after it say what that means for Windows networks and for the
other services you are likely to have.

### The `subnet_recon` scenario

`pta run` (or `dolos start`) lets a planner work through the scope on its own: it proposes a
step, the cage decides, the planner reads the result and picks the next step.

**The scripted planner (the fallback and the test scenarios) has a fixed order** (the LLM
agent picks its own order, and the approval comes at its first step that is not discovery):

1. **Scan, nmap only:** ping sweep (excluded addresses passed to `nmap --exclude`), a port
   scan of every live host, version detection on the open ports.
2. **Results:** hosts, open ports, versions, and the follow-ups Dolos plans. With
   `approve_followups: true` (the default) the run waits here for `./dolos approve`. The wait
   does not count toward `max_duration_s`; without an answer within `approval_wait_s` (default
   8 hours) the run ends without follow-ups. The scan window and the authorization still hold
   once you approve.
3. **Follow-ups by open port:** web paths, fingerprint and content on web servers, host keys
   on SSH, shares, dialects and users on SMB, the RootDSE, SRV records and user names on a
   domain controller, banners on anything else.

The scripted planner is not an LLM, but it imitates how an AI agent works a network, so the
telemetry looks like one:

- **Adaptive.** A sweep finds live hosts, each live host gets a port scan and version
  detection, each open service gets follow-ups that fit it: web paths for a web server, host
  keys for SSH, a share listing for SMB, the RootDSE for a domain controller. A readable
  `robots.txt` makes it dig further; a RootDSE that names the domain leads to its SRV records.
- **Varied but replayable.** Order, parameters and path choices come from a seeded random
  generator. Two runs differ; the same seed (`--seed`, or `seed:` in the config) replays a run.
- **Hops between hosts** in the follow-up phase, with a preference for the host it just
  looked at.
- **Agent rhythm** in the follow-up phase: quick bursts of tool calls, a pause of a few
  seconds to "think" after a finding, now and then a long deliberation. The
  [pace](#pace-fast-to-low-and-slow) stretches or shortens those pauses. The scan phase runs
  straight through, like a scanner.
- **Explains itself.** Every step carries a one-line reason, written to the audit log as
  `planner_note`.

```text
$ pta run config/lab.yaml
scenario subnet_recon, seed 42, scope ['10.66.2.8/29']
[   1.5s]  1. ping_sweep       map live hosts in 10.66.2.8/29
...
[ 119.6s] 16. nse_safe         LDAP on 10.66.2.13:389: looks like a domain controller; read its RootDSE
[ 136.0s] 17. dns_srv_lookup   10.66.2.13 is a domain controller for dolos.lab: ask its DNS for the domain's SRV records (other DCs, Kerberos, global catalog)
[ 137.3s] 18. nse_safe         which SMB dialects does 10.66.2.13 speak, and does it require signing?
[ 138.7s] 19. smb_list_shares  SMB on 10.66.2.13: list its shares without credentials
...
done: 23 steps in 171s (no more leads); hosts found: 10.66.2.10, 10.66.2.11, 10.66.2.12, 10.66.2.13
```

The lab config sets `approve_followups: false`, so the demo and CI run unattended. Without it,
`pta run` in a terminal asks before the follow-ups. On the practice lab this run leaves no blind spots, and the
[`ai_agent_recon_burst`](detections/ai_agent_recon_burst.yaml) rule sees seven recon techniques
from one source.

### Windows and Active Directory

Dolos runs wherever Docker runs: on premises, in a branch office, or in any cloud (Azure,
AWS, Google Cloud). Many of those networks are Windows networks with Active Directory, and
Dolos handles them with the same read-only actions:

- **Host discovery over TCP.** Firewalls often drop ping: the Windows firewall does by
  default, and so do many cloud security groups. So the sweep also knocks on the usual
  server ports (22, 80, 135, 139, 443, 445, 3389, 5985) next to ICMP echo.
- **What a Windows service tells any client**, through allowlisted NSE scripts: SMB dialects,
  signing and clock (`smb-protocols`, `smb2-security-mode`, `smb2-time`), the NTLM info of RDP,
  SQL Server and web logins (`rdp-ntlm-info`, `ms-sql-ntlm-info`, `http-ntlm-info`: computer
  name, domain, Windows build), and SQL Server's version (`ms-sql-info`).
- **Domain controllers.** LDAP on 389 or 3268 gets an anonymous RootDSE read
  (`ldap-rootdse`), which names the domain. Only then, if the host also runs DNS, the planner
  asks that server for the domain's SRV records (`dns_srv_lookup`): the DC locator records for
  LDAP, Kerberos, the global catalog and password changes.
- **More of what a domain controller tells anyone.** The RootDSE once more over UDP, the way
  Windows clients locate a DC (`cldap_ping`); the RPC services its endpoint mapper lists
  (`rpc_endpoint_enum`, `rpcclient epmlookup`); the password and lockout policy, if it gives it
  without a logon (`password_policy_discovery`: minimum length, complexity, lockout threshold);
  and the domains it trusts (`domain_trust_enum`). The policy is evidence in the report for
  the defender: it shows how much guessing an account allows. Dolos itself never tries a
  password.
- **Names for addresses.** A DNS server in the scope is asked for the PTR names of the scope
  networks (`reverse_dns_sweep`, `nmap -sL`). The cage refuses a DNS server outside the scope,
  so an internal address list never goes to an outside resolver.
- **Certificates and enrollment.** TLS ports (443, 636, 3269, 3389, 8443 and others) get their
  certificate read (`tls_cert_inspect`): the subject names the host, other names in it are
  listed as seen and never scanned. Web hosts and DCs are checked for AD Certificate Services
  web enrollment on `/certsrv/` (`adcs_endpoint_discovery`, status code only).
- **RDP** gets whether it requires NLA, its NTLM info and its certificate (`rdp_fingerprint`).

The practice lab has a Samba Active Directory domain controller (`dc.dolos.lab`) to try this
on, and three detections watch for it (see [Detections](#detections)).

### Beyond Windows: mail, files, WordPress, SNMP and DNS

The same rule applies to the services found in most networks next to Active Directory: ask
what any client may ask, and stop there.

- **UDP.** Next to the TCP scan, each host gets a short UDP scan of at most 100 ports (DNS,
  DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, syslog, SSDP among them).
- **SNMP.** An agent that answers the community `public` gets its system description,
  name and interfaces read (`snmp_query`).
- **DNS.** Every DNS server is asked for a zone transfer of every domain the run has learned
  (`dns_zone_transfer`, with `dig axfr`). The domain can come from LDAP, from a mail server's
  greeting or from an NTLM banner.
- **Mail.** An SMTP server gets `smtp-commands`, whose greeting usually names the mail domain,
  and then a user enumeration against that domain (`smtp_user_enum`).
- **NFS.** A portmapper or NFS port gets its export list read (`nfs_list_exports`); nothing is
  mounted.
- **WordPress.** A site with `/wp-login.php`, or one that httpx recognises as WordPress, gets
  its plugins, themes and authors listed (`wordpress_enum`). This uses nmap's
  `http-wordpress-enum` and `http-wordpress-users`, not WPScan: WPScan downloads its
  vulnerability database from the internet at every start, and nothing in Dolos phones home.
- **Banners.** IMAP, POP3 and VNC get their safe info scripts (`imap-ntlm-info`,
  `pop3-ntlm-info`, `vnc-info`).
- **Databases.** SQL Server, MySQL, Redis, Elasticsearch and MongoDB ports get the product and
  version they tell any client (`db_fingerprint`); nothing is queried.
- **Exposed management.** A Docker API (2375, 2376) or a Kubernetes API or kubelet (6443,
  10250) is asked only whether it answers without a logon and which version it runs
  (`container_api_probe`). rsync lists its modules (`rsync_module_list`), IKE on UDP 500 names
  its VPN product (`vpn_ike_fingerprint`) and TFTP on UDP 69 its server (`tftp_probe`). No file
  is fetched: guessing TFTP file names is out.

### Pace: fast to low-and-slow

Some intruders are patient: they leave minutes or hours between probes, so that no detection
window ever fills up. Choose how fast a run moves with `pace:` in `scope.yaml`, `--pace` on
`pta run` and `./dolos start`, the pace question in `./dolos init`, or the pace choice in the
dashboard:

| Pace | Pauses between steps | nmap | Longest run | What it is for |
|---|---|---|---|---|
| `fast` | a quarter of normal | the environment's ceiling | 1 hour | a quick check |
| `normal` (default) | seconds, now and then longer | the environment's ceiling | 1 hour | an agent at work |
| `slow` | ten times normal: tens of seconds to minutes | at most `-T2` | 12 hours | a cautious intruder |
| `crawl` | 200 times normal: about a minute to most of an hour | `-T2`, 120 seconds between probes, at most 100 ports a scan | 12 hours | low and slow |

- **The cage enforces it, not the planner.** The pace sets the nmap timing ceiling, the delay
  between probes (`--scan-delay 120s`, a fixed flag) and the port cap on every scan, like the
  timing ceiling. A planner cannot set the delay itself, and a crawl refuses a port list longer
  than the cap. The audit log records the pace in `run_start` and every value it changed
  (`capped`).
- **A crawl takes hours.** One 100-port scan at 120 seconds a probe takes over three hours, so
  at `slow` and `crawl` one action may run up to one or four hours. No action outlives the scan
  window or the run: a tool that is still running when either ends is stopped. Give a crawl a
  scan window long enough to finish, and `max_duration_s` up to 12 hours (`./dolos init`
  proposes 4 hours for `slow` and 12 for `crawl`).
- **One run is enough to learn where your rules go blind.** The report works out, per rule, at
  which pace it stops firing, and puts that next to the pace this run actually had:
  [At what pace the rules go blind](#at-what-pace-the-rules-go-blind).

## The report

The report is a work list, not a description. It answers two questions, in this order.
`out/report.md` and the dashboard (where it is the first card once a run has ended) show the
same parts:

- **Summary:** how many hosts were found, how many routes to close, and whether your SOC saw
  the run (or that this is not checked yet).
- **Part 1: what an intruder learns.** *Close these routes*, most impact first, with a concrete
  action per host; *Hosts and services*: every live host, its maker and what runs on each
  open port, with notes such as a fragile device that was left alone; *Known exploited
  vulnerabilities* (below); and the *network segments*.
- **Part 2: would your SOC have seen it.** *Your SIEM*: the result of
  [`dolos compare`](#matching-a-run-with-your-siem), per technique seen or missed and what to
  do. Until you have run it, this part gives the three steps. *Find each step in your SIEM*:
  per step the UTC time, how long it took, the technique, the exact command, the target and
  what Dolos's sensor logged, to look it up in your own logs. *Where to place a decoy*: the
  [three places](#where-to-place-a-decoy) where a decoy pays off most. *Visible on the
  network*: what Dolos's own sensor recorded of each technique. That is a witness, not a
  verdict: if your SIEM missed something that was visible here, the data existed, and the
  gap is in what your SOC collects or in its rules.
- **Appendix:** A. the [Dolos rule pack](#where-the-rule-pack-falls-short) run on Dolos's own
  sensor (which of the shipped rules caught what, what would make them catch the rest, and
  [at what pace they go blind](#at-what-pace-the-rules-go-blind)); B. when each step showed up in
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
[`detections/`](detections/) into your own Sentinel to see what fires there, and
[match the run with your SIEM](#matching-a-run-with-your-siem) to see what your SOC
saw of it.

### Where to place a decoy

A decoy is something new that no legitimate user touches: a host on an unused address, a
share, a web path, a DNS record, an account. Any touch is an alert you can trust, but only if
an intruder comes there. The run shows where it did, so the report names the **three places**
where a decoy pays off most, picked one at a time:

1. **What your SOC missed:** a decoy there gives an alert where detection falls short. From
   `dolos compare` when you ran it; until then from the Dolos rule pack, and the report says so.
2. **What it adds:** each place covers what the earlier picks did not, so two file servers do
   not take two of the three places while a technique is still uncovered.
3. **How early the intruder came there:** a decoy at step 3 fires before it has learned much.

| Decoy | Proposed where | Only when the run |
|---|---|---|
| A host on an unused address | the free address among the live hosts of a segment that was swept, in scope and not excluded | swept or scanned that segment |
| A share with a decoy document | a server whose shares were listed | listed shares there |
| A canary path (`/backup.zip`, `/.env`) | a web server that was probed | probed that web server |
| A DNS record | the DNS server | queried DNS (reverse sweep, zone transfer) |
| A honeytoken account | the domain found | looked up accounts, the password policy or trusts |

Never on a fragile or excluded host, and never an existing host or share: a real user would
touch it. A decoy host counts only what touching its address proves (the sweep and the scan);
what it offers besides is named, not counted. This is advice: Dolos places nothing and sends
nothing for it, and the three places are in `report.json` (`decoys`) for your own tooling.

### Known exploited vulnerabilities

The agent can choose `vuln_scan` for a host whose software it wants to know. On the network
this is nmap version detection, the same packets as `service_detect`: nothing is exploited
and no vulnerability is probed, so no check can knock a machine over. The cage then compares
each version nmap identified with a local copy of the CISA list of known exploited
vulnerabilities (KEV, about 1,300 CVEs with their affected versions from the NVD). That lookup
happens on the Dolos host only.

Every service gets one outcome, with its reason. Nothing is thrown away:

| Outcome | When |
|---|---|
| **vulnerable** | the exact version is inside a KEV CVE's affected range, it is not a distribution package, and every part of the CVE's configuration matches. This becomes the route *Known exploited vulnerabilities in the versions found* (high impact). |
| **possibly vulnerable** | the product is on the list, but the version is too coarse (`1.4` where the range needs `1.4.35`), it is a distribution package that may carry a backported fix (Ubuntu, Debian, RHEL), or the CVE needs a platform the host did not show |
| **unknown** | could not be assessed: nmap gave no product or version, or only guessed the service from its port number |
| **no match** | product and exact version known, and no KEV CVE applies (listed in appendix D) |

It is version-based: a vendor that backported a fix without changing the version number gives
a false *vulnerable*, and that is why the route states that assumption. Use it to decide what
to patch or check first, not as proof.

The list comes in through a deliberate download, never during a run:

```bash
./dolos update-cve                     # names the two URLs, asks, then downloads (NVD and CISA)
./dolos update-cve --from nvd-1.json nvd-2.json kev.json   # offline: files you fetched yourself
```

The request names no product of your network: it is the same list for everyone. The file is
stored as `config/cve/known_exploited.json`. Without it, `vuln_scan` still identifies versions
and the report says there was no list; `./dolos up` and `./dolos start` warn when the list is
missing or older than 30 days.

### Network segments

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

### Close these routes

The work list comes from **what an attacker could try next**, given what the run saw. This is
analysis on paper: Dolos tests none of it, and the cage has no action that could. Each route
has a fixed impact class, by what an attacker would gain: **high** for accounts or the domain
(passing on a logon, certificate enrollment, known accounts with a place to log on),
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

- **Fixed rules find them, not AI.** Twelve rules in [`paths.py`](src/pta/planner/paths.py)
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

### Where the rule pack falls short

This is appendix A of the report: the rules Dolos ships, on what Dolos's own sensor recorded.
It tells you whether those rules work against this behaviour before you import them; what
your own SOC saw is part 2. Seeing something and alerting on it are different, and need different work. For every step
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

### At what pace the rules go blind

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

### Why the agent took each step

The run's trace ("Who drove the run" in the report, and the dashboard's step list) explains
every step:

| Column | Where it comes from |
|---|---|
| **Goal** | The agent's objective, 1 to 5 ([the five goals](#the-ai-is-in-the-drivers-seat)). The model names it; for a scripted step it follows from the action. |
| **Builds on** | The earlier steps whose results led to this one. The model names them; Dolos keeps only steps that exist and that the cage allowed. |
| **Why** | The model's own thought, or the scripted planner's note. |
| **Expected** | What the model expected to find, in its own words. |
| **Learned** | What the step actually returned, as Dolos read it from the output: by fixed rules, not by the model. Shown for the model's steps: it is the same line the model reads back. |
| **Cage** | Allowed, or refused and why. |

The goal, the steps it builds on and the expectation are written to the audit log with each
action (`explain`), next to the thought. A small model may leave them out; the step still runs.

## Detections

Dolos ships 21 Microsoft Sentinel scheduled analytics rules, one per file, in the format of the
Azure-Sentinel repository, so each can be imported into Sentinel as it is. They read the logs
you already collect, through Sentinel's ASIM parsers (see below), so it does not matter which
product recorded the recon. The rules come in two sets:

- **The default set**, [`detections/`](detections/): 9 rules that an endpoint-heavy Sentinel
  can feed with Defender for Endpoint, Defender for Identity, and Windows or Linux logs.
- **The sensor set**, [`detections/sensor/`](detections/sensor/): 12 rules that need a network
  sensor or a web server log of their own. Import them only if you have such a source. Where
  you have none, a [canary or decoy](#where-no-log-source-can-see-it-deception) catches the
  same recon better than a rule could.

By log type: 11 rules read network sessions, 4 web requests, 3 DNS queries, 2 authentication
events, and 1 combines all four. The report shows for each rule which Sentinel source can carry
it ("In Sentinel" in the rules table).

**Default set**

| Rule | Severity | ATT&CK | Fires on | Caught in an endpoint-heavy Sentinel by |
|---|---|---|---|---|
| [`tcp_port_scan`](detections/tcp_port_scan.yaml) | Medium | T1046 | ≥ 10 ports refused or unanswered on one host | Firewall logs; Defender for Endpoint on onboarded hosts (partial) |
| [`host_discovery_sweep`](detections/host_discovery_sweep.yaml) | Low | T1018 | ICMP echo to ≥ 3 hosts (lab threshold; raise it for real networks) | Firewall logs that record ICMP; Defender for Endpoint does not |
| [`kerberos_user_enumeration`](detections/kerberos_user_enumeration.yaml) | Medium | T1087.002 | Kerberos AS requests for ≥ 5 distinct names from one source | DC events 4768/4771; Defender for Identity alerts on it too |
| [`smb_null_session`](detections/smb_null_session.yaml) | Medium | T1135 | SMB logon without a password (Samba auth audit) | Samba's audit log; on Windows file servers, Defender for Identity's SMB reconnaissance alert |
| [`dns_zone_transfer`](detections/dns_zone_transfer.yaml) | Medium | T1590.002 | An AXFR or IXFR request from a host that is not a known secondary | Windows DNS server logs; Defender for Identity alerts on it too |
| [`ad_srv_record_enumeration`](detections/ad_srv_record_enumeration.yaml) | Medium | T1018 | ≥ 8 distinct SRV lookups from one source, including DC locator records | Windows DNS server logs |
| [`reverse_dns_sweep`](detections/reverse_dns_sweep.yaml) | Low | T1590.002 | PTR queries for ≥ 8 distinct addresses within 5 minutes (lab threshold) | Windows DNS server logs |
| [`ssh_fingerprinting`](detections/ssh_fingerprinting.yaml) | Medium | T1046, T1595.002 | ≥ 3 SSH handshakes that failed before login | sshd's own log via Syslog |
| [`ai_agent_recon_burst`](detections/ai_agent_recon_burst.yaml) | High | T1595, T1046, T1018 | ≥ 3 different recon techniques from one source within the query period | Any of the sources above |

**Sensor set (optional)**

| Rule | Severity | ATT&CK | Fires on | Without a sensor: decoy advice |
|---|---|---|---|---|
| [`udp_port_scan`](detections/sensor/udp_port_scan.yaml) | Medium | T1046 | UDP to ≥ 5 distinct ports on one host | A decoy host on an unused address |
| [`rpc_endpoint_enum`](detections/sensor/rpc_endpoint_enum.yaml) | Low | T1046 | ≥ 3 endpoint mapper lookups (`ept_lookup`) from one source | A decoy host on an unused address |
| [`ldap_anonymous_rootdse`](detections/sensor/ldap_anonymous_rootdse.yaml) | Low | T1018 | A RootDSE read over TCP: how recon tools find the domain; Windows clients use a UDP LDAP ping | A Defender for Identity honeytoken account |
| [`password_policy_discovery`](detections/sensor/password_policy_discovery.yaml) | Low | T1201 | The domain password policy read over SAMR | A Defender for Identity honeytoken account |
| [`domain_trust_enum`](detections/sensor/domain_trust_enum.yaml) | Low | T1482 | Trusts listed over Netlogon, or an LDAP search for trustedDomain objects | A honeytoken account or decoy AD object |
| [`nfs_export_enumeration`](detections/sensor/nfs_export_enumeration.yaml) | Low | T1135 | A mount daemon asked for its export list | A decoy NFS export that alerts on mount |
| [`snmp_default_community`](detections/sensor/snmp_default_community.yaml) | Medium | T1602.001 | An SNMP agent answered the community `public` or `private` | A decoy SNMP device that alerts on any community |
| [`smtp_address_probing`](detections/sensor/smtp_address_probing.yaml) | Medium | T1589.002 | ≥ 10 recipients tried in one SMTP session without a message being sent | A monitored honey mail address |
| [`web_sensitive_file_probe`](detections/sensor/web_sensitive_file_probe.yaml) | Medium | T1595.003 | Any request for `/.env`, `/.git/HEAD`, `/server-status`… | A canary file on the web server |
| [`web_content_discovery`](detections/sensor/web_content_discovery.yaml) | Low | T1595.003 | 4xx answers for ≥ 5 distinct paths on one server | A canary file on the web server |
| [`wordpress_enumeration`](detections/sensor/wordpress_enumeration.yaml) | Medium | T1595.002, T1589.003 | ≥ 5 plugin or theme paths, or ≥ 3 author pages, probed on one site | A canary plugin path or author page |
| [`adcs_endpoint_discovery`](detections/sensor/adcs_endpoint_discovery.yaml) | Low | T1046 | Any request for `/certsrv/`, the AD CS web enrollment pages | Remove the pages, or a canary path |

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

### How the rules read your logs (ASIM)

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
"Account enumeration reconnaissance"). [`pta compare`](#matching-a-run-with-your-siem) counts
those alerts as detections for the techniques they cover.

Locally, Dolos does the same thing on a small scale. Its own network sensor (Zeek) and the
practice lab's servers write logs, Dolos turns them into the four ASIM tables, and the local
Kusto emulator gets a function with each parser's name that reads those tables. The rules run
there unchanged, which is how Dolos checks them before you import them.

### Where no log source can see it: deception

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

### In your own Sentinel

Import the YAML files in [`detections/`](detections/) as scheduled analytics rules. Add the
ones in [`detections/sensor/`](detections/sensor/) only if you have the source they name. Then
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

### Sigma: the rules for any SIEM

[`detections/sigma/`](detections/sigma/) holds [Sigma](https://sigmahq.io/) versions of the
seventeen rules that translate well, with the same split: the sensor set's versions are in
[`detections/sigma/sensor/`](detections/sigma/sensor/). Sigma is an open rule format that converters such as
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
  single-event rules convert. In Sentinel, use the KQL rules in [`detections/`](detections/)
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

### Matching a run with your SIEM

After a run in your own network, the useful question is not "did the Dolos rules fire",
but "what did my SOC see of what the AI did?". That covers every rule and product, including
your own rules and your EDR. Dolos answers that in three steps, and nothing is sent anywhere:

1. **The query.** After every run, Dolos writes three queries next to the audit log:
   `out/sentinel_query.kql` (Microsoft Sentinel), `out/splunk_query.spl` (Splunk Enterprise
   Security notables) and `out/elastic_query.esql` (Elastic Security alerts). You can also
   run `pta siem-query --siem sentinel|splunk|elastic`. Each query finds every alert in the
   run's time window that names the Dolos host's IP. The run records that IP itself: the
   address the host sends from towards the scope, which is what your sensors see.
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
alerts carry only `T1087` for a `T1087.002` step) and its time window covers the step. Imported
Dolos rules are recognized by name, so their techniques are known even when the alert omits
them, and so are Defender for Identity's reconnaissance alerts (such as "Account enumeration
reconnaissance" or "Network-mapping reconnaissance (DNS)"): they count as detections for the
techniques they cover. **Missed** means the run did this and no alert covers it: a blind spot in your SOC. For
each, `compare.md` says what to do. With the run's own `out/report.json` next to it, it knows
whether Dolos's sensor recorded the step: then the source exists and has to reach your SIEM,
or a rule is missing there (and it names the shipped Dolos rule to import, from the sensor
set only if you have that source). Where no source can see it, it names a decoy. Alerts
that name the Dolos IP but no matching technique are listed separately for you to check by hand.
They never count as a detection.

If the host sits behind NAT, or the run predates this feature, give the address your SIEM sees
with `pta siem-query --source-ip <IP>`. The Sentinel query is tested against tables shaped like
Sentinel's in the Kusto emulator; the Splunk and Elastic queries use the standard fields of
Enterprise Security and Elastic Security, but have not been run against a live instance yet.

### The log marker

At the end of a run, Dolos sends one harmless, unique string: `dolos` plus the run's id, such
as `dolos1450a76f81b4`. Search your SIEM for it and you see which of your logs actually
arrive. It is not an attack technique.

- **What it sends.** One GET for `/<marker>` to at most 5 web servers the run found, and one A
  query for `<marker>.<domain>` to at most 2 DNS servers in scope, only for an internal domain
  the run learned. The query uses `dig +norecurse +tries=1 +nocookie`, so the server does not
  forward the name outside your network. No logon, no user name, no write. Found no web or DNS
  server? Then nothing is sent, and the report says so.
- **When.** Only after a run that ended on its own: out of leads, out of steps, or at its time
  limit. Its few seconds do not count towards `max_duration_s`. Never after a stop, a closed
  scan window, an expired authorization or a missing approval.
- **How it is kept apart.** The cage builds the value from the run's id and refuses any other.
  It refuses the action from any planner: the model never sees it and cannot choose its target
  or value. It goes through the same scope, exclusion, fragile-host and window checks, and is
  logged as its own audit event, `marker`. So no technique, detection count, attack path,
  decoy, pace analysis or agent score includes it. The report's rule pack runs on the
  telemetry from before it, so it cannot make a Dolos rule fire. A test checks that no shipped
  rule fires on the marker traffic alone.
- **Where to look.** `out/marker_search.kql` is a time-bounded Sentinel `search` for the marker,
  with the count and first time per table. `search` reads every table: on a big workspace it
  can be slow and cost money. `sentinel_query.kql` also returns rows of kind `marker`, and
  `compare.md` shows them per table. Alerts that began once the marker went out are listed
  apart and count for no step. Splunk and Elastic do not search for it yet.
- **What it proves.** A table that has it receives that log source: that one works. Nothing
  more: a web marker says nothing about SMB, LDAP or Windows logs. Not finding it is a hint,
  not proof.
- **Never allowlist it.** Do not write a rule or exclusion that matches the marker. An
  attacker who knows the pattern could hide behind it. Dolos ships none.

Turn it off with `log_marker: false` in `scope.yaml`.

For each technique your SIEM missed, `compare.md` also says what the export's telemetry shows
around its steps (from the same rows as the chain below): *log rows seen, no alert: check the
rule*, *no log rows seen: check log collection*, or *cannot tell: no telemetry in the export*.

### Measuring the chain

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

## Deploy in your own network

One Linux host with Docker, inside the network you want to test. Dolos scans from that host,
runs its own network sensor (Zeek) on it, and evaluates the detections in a local Kusto
emulator. That sensor is only Dolos's own check; the detections themselves run on the logs
you already collect in Sentinel.
Nothing leaves the host.

> **Assessing Dolos for production?** [`docs/production/`](docs/production/README.md) has
> the threat model, the data protection description (GDPR), the operations runbook, the
> checklist for client engagements, the mapping to NIS2, ISO/IEC 27001, BIO and GDPR, and the
> residual risks.

```bash
git clone https://github.com/securityassist/Dolos.git && cd Dolos/deploy
./dolos up        # build and start Dolos and the local Kusto emulator
./dolos init      # the wizard: scope, exclusions, which model, pace, authorization
./dolos start     # start a run in the background (--pace slow for a patient intruder)
./dolos status    # phase, steps, scan results
./dolos approve   # continue after the scan results (--skip-host IP to leave hosts out)
./dolos stop      # emergency stop, at any moment
./dolos report    # the detection report of the last run
./dolos siem      # the query that finds this run's alerts in your SIEM
./dolos compare export.csv   # what your SOC saw of what the AI did, and how fast
./dolos dashboard # the same in a local web page: shows its link
```

**`./dolos init`** looks at the host's interfaces and proposes the subnet of the default route
as the scope (narrowed to a /24 if the subnet is wider than /16). It first asks whether the
network is production or test. The host's own address is always excluded. In production the
default gateway is excluded too: everyone's traffic depends on it, it often belongs to another
team, and a router that blocks scanners could cut Dolos off mid-run. In a test network it stays
in scope, as it is one of an intruder's first targets (its admin page, DNS, UPnP). You add
anything else that must never be touched, such as critical servers. It asks which model drives the run, the [pace](#pace-fast-to-low-and-slow),
whether to wait for your approval after the scan, the maximum run time, the interface for the
network sensor, and an explicit confirmation that you are authorized to test
the scope: your name, the engagement letter or change ticket, and the last day the authorization
covers. Then it asks whether this is a production or a test network: production asks for the
scan window (office hours by default), test has none, so runs may act at any hour (see
[Production safeguards](#production-safeguards)). The result is `config/scope.yaml`, validated before it is
written; edit it by hand or run the wizard again. Flags make it scriptable:
`./dolos init --yes --authorized-by "Jane Doe" --reference CHG-1234 --valid-until 2027-03-31
--window "mon-fri 09:00-17:00" --scope 192.168.10.0/24 --exclude 192.168.10.5`; for a test
network, `--environment test` without `--window`.

### Following and approving a run

`./dolos status` shows the steps, the scan results and whether the run waits for your approval
([the order of a run](#the-subnet_recon-scenario)):

```text
$ ./dolos status
status:   awaiting_approval
phase:    results
scope:    10.66.2.8/29   excluding 10.66.2.12
  [   1.5s]  1. ping_sweep       map live hosts in 10.66.2.8/29, skipping 10.66.2.12
  [   1.9s]  2. port_scan        10.66.2.11 answered the sweep: scan its top 500 TCP ports
  ...
scan results: 2 live host(s)
  10.66.2.10
         80  http nginx 1.27.5
  10.66.2.11
         22  ssh OpenSSH 9.7
planned follow-ups: 2
  10.66.2.10      http_probe       web server on 10.66.2.10:80: look at the front page and a few usual paths
  10.66.2.11      nse_safe         SSH on 10.66.2.11: collect its host keys

WAITING FOR APPROVAL since 14:05 UTC; the run's own time stands still meanwhile.
  Continue with:    dolos approve
```

**`./dolos stop`** sends the run a stop signal: the tool that is running (nmap, curl,
smbclient) is killed at once with its whole process group, and the audit log records the
interrupted action and `run_end stopped=operator`.

> **Safety notes.** Dolos only ever does the read-only actions in its registry, inside the scope, minus
> the exclusions; the cage refuses everything else and logs it. Still, scans can trip alarms
> and fragile devices: tell your SOC, and exclude what you would not scan by hand. Dolos runs
> on the host's network here, so the lab's network isolation of Kusto no longer applies:
> Kusto listens on `127.0.0.1` only; the cage refuses loopback, and the wizard excludes the
> host's own address (keep it in `exclude:` if you edit the config by hand).
> Files in `deploy/out/` and `deploy/config/` belong to the owner of the `deploy/` folder, the
> account the container runs as.
> `./dolos up` accepts Microsoft's EULA for the Kusto emulator, as in the lab.

To try this without a real network, the practice lab can stand in for one: with the lab
running (`make lab-up`), give the wizard `--scope 10.66.2.8/29 --interface pta-lab0`. If the
lab's Kusto already holds port 8080, start the field one on another port:
`KUSTO_PORT=8081 ./dolos up` (and keep `KUSTO_PORT` set for the other commands).

### The dashboard

While Dolos is up, it serves a local web page ([screenshot](#quick-start)) with the same controls:
the configuration and who authorized it, a start button with a choice of pace, the run's
steps as they happen (each with its goal, the steps it builds on, the model's own reasoning
and what it expected, or marked as scripted), the scan results with a tick box per host for
the approval, the detection report with who drove the run and its summary, the **full report**
(the whole `report.md`, opened under the summary), and an emergency-stop button that is always
in view while a run is active. CLI and dashboard work
on the same run and can be mixed; closing the dashboard does not stop a run.

Once a run has ended, the report starts with an **attack graph**: Dolos (an attacker on the
network without an account) on the left, the hosts with a weakness in the middle, and what a
route there gives on the right (accounts or the domain, a foothold, data, information). Each
line from Dolos to a host is labelled with its weakness: a known exploited CVE (red), a
possibly vulnerable version (orange, dashed, and no route until it is confirmed) or a
misconfiguration such as "SMB signing not required" (purple). Click a line or a box, or tab
to it and press Enter, for the evidence, the assumptions and how to close it. The graph is
drawn from the same routes as the report, which has it as text under *Routes at a glance*. It
shows the network level that unauthenticated recon can see; it does not read Active
Directory's permissions.

The report card is laid out for the people who act on it, in three parts:

- **Summary:** tiles (live hosts, routes to close, known exploited vulnerabilities, whether your
  SIEM saw the run, blind spots, decoy places, where the run's time went) and two short lists of
  next steps, one for the SOC and one for IT.
- **Part 1, what an intruder learns:** a **network map** of what sits where: each segment as a
  line, Dolos's own position, what was never touched, and every live host grouped by what it
  most likely is (from its ports and maker: a guess, and the page says so), with its open ports
  coloured by risk and the proposed decoys drawn dashed. Below it the **attacker's route**, step
  by step, then the attack graph and the routes to close.
- **Part 2, would your SOC have seen it:** an **ATT&CK matrix** of every technique Dolos can
  execute, lit where the run executed it, with what recorded it, which rule fired and what your
  SIEM saw; a rule that fired on a technique the run did not execute is flagged as a likely false
  positive. A **timeline** in UTC shows each tool's start and end, coloured by tactic, with the
  agent's thinking time between steps. The **SOC hunt** table gives per step the time, the
  exact command (with a copy button), the target, the technique and what Dolos's sensor logged,
  filterable by tactic or text, with the run's Sentinel query underneath.
- **Part 3, what to do:** the decoy places, a fix list for IT (most serious first) and the
  run's quality (time-outs, refused steps, where the agent kept returning).

Clicking a host on the map or a step anywhere highlights it on the map, the route, the
timeline and in the hunt table. Everything is built from the audit log and the sensor's
telemetry of that run; nothing is fetched from elsewhere.

`./dolos dashboard` shows the link. The token in it stays the same, so you can keep the link;
`./dolos dashboard --new-link` replaces it, and the old one stops at once. Treat the link like a
password: it shows the weak spots found and can start a scan.

It listens on `127.0.0.1:8765` only, never on the network. From another machine use an SSH tunnel
(`ssh -L 8765:127.0.0.1:8765 <dolos-host>`), or let VS Code forward the port. If 8765 is taken on
your own machine, use another local port (`-L 18765:127.0.0.1:8765`) and change the port in the
link. If it is taken on the Dolos host: `DOLOS_DASHBOARD_PORT=8766 ./dolos up`, and keep it set
for `./dolos dashboard`.

Every API call needs the token, the server checks the Host and Origin headers (no DNS rebinding,
no cross-site requests), the page loads nothing from the internet, and data from scanned hosts is
always shown as text, never as HTML.

### Production safeguards

A config written by `dolos init` says `environment: production` unless you chose a test
network, and production is also the default for a config that names no environment. The
practice lab's configs say `environment: lab`. In production the cage enforces, on every single
step:

| Safeguard | What happens |
|---|---|
| **Authorization period** | `authorization.reference` and `valid_until` are required, and the period may be at most 366 days. Before `date` or after `valid_until` the cage refuses every action, and `dolos start` will not start. |
| **Scan window** | `window:` (days, start, end, time zone) is required. Outside it every action is refused, and a run that is still going when the window closes stops at the next step. Office hours are the default, so the SOC is there to notice the run. |
| **Timing ceiling** | nmap runs no faster than `-T3`, nmap's own default. A planner that asks for more gets `-T3`, and the audit log records the change (`capped`). |
| **Pace** | At `slow` and `crawl` nmap runs no faster than `-T2`; at `crawl` every probe waits 120 seconds and a scan covers at most 100 ports. The cage sets these on every scan, whatever the planner asks, and records them (`capped`). No action runs past the end of the scan window or the run. See [Pace](#pace-fast-to-low-and-slow). |
| **Fragile devices** (every environment) | As soon as a scan shows a printer port (9100, 515, 631) or an industrial or building control port (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, BACnet 47808, IEC 104 2404, OPC UA 4840, Niagara Fox 1911) open on a host, the cage excludes that host for the rest of the run. Raw print ports print what they receive, and old controllers can hang on a probe. The host stays in the results, with a `fragile_host` record in the audit log. |
| **Retention** | `retention_days` (default 90). The audit log, results, reports and sensor logs contain host names and account names, which can be personal data. `./dolos purge` lists what is older than that; `./dolos purge --yes` deletes it. |

**`environment: test`** is for a test network: the authorization period holds just as in
production, the fragile-device rule, pace and retention too, but there is no scan window (runs
may act at any hour) and the timing ceiling is `-T4`. A `window:` written by hand is still
enforced. Choose it only when the authorizer agrees that nobody needs to watch the run as it
happens.

Every run records the policy it ran under (`environment`, pace, timing ceiling, period, window) in
its `run_start` audit record, next to the authorization.

### Supply chain and container hardening

You build the images yourself, from this repository; nothing is pulled from a Dolos registry.
What goes into them is pinned, and tests keep it that way
([`tests/test_supply_chain.py`](tests/test_supply_chain.py)):

- **Base and service images by digest.** The Python base image, Zeek, Ollama and the Kusto
  emulator are pinned by `sha256` digest, so a rebuild gets exactly the same image.
- **Python packages by hash.** The image installs its dependencies from
  [`requirements.lock`](requirements.lock) with `pip --require-hashes`, then Dolos itself
  without any further downloads. httpx is a pinned release binary, checked against its
  SHA-256. ffuf and kerbrute are built from source in the image, because their published
  binaries carry known vulnerable code; every Go module is verified against the public Go
  checksum database.
- **GitHub Actions by commit SHA**, not by a tag that can be moved.
- **Checked on every push:** `pip-audit` on the lockfile, a CycloneDX SBOM of the image (kept
  as a CI artifact), and an image scan that fails on any critical vulnerability with a fix
  available. Dependabot proposes updates to every pin as a pull request, and CI tests each one.

The container that runs in your network is unprivileged:

| Container | Runs as | Capabilities | Root filesystem | Network |
|---|---|---|---|---|
| `dolos` | the owner of the `deploy/` folder (never root) | none, except `CAP_NET_RAW` on the nmap binary alone, for the ping sweep and the UDP scan | read-only | host network: scans leave from this host, as a real agent on it would |
| `zeek` (Dolos's own sensor) | the owner of the `deploy/` folder (never root) | `NET_RAW` and `NET_ADMIN` on the zeek binary alone, for packet capture; all others dropped | read-only | host network, listen only |
| `kusto`, `ollama` | the vendor image's default | Docker's defaults | writable | published on `127.0.0.1` only |

#### Prebuilt and signed (optional)

Each release also publishes the same image to GitHub's container registry
(`ghcr.io/securityassist/dolos:<version>`), signed with cosign and with build provenance
attested by GitHub Actions; the release lists its digest and attaches its SBOM. To use it:

```bash
DOLOS_IMAGE=ghcr ./dolos up     # keep DOLOS_IMAGE=ghcr set for later ./dolos up calls
```

`./dolos` looks up the image for this checkout's version, pins it by digest, and verifies it
before it starts anything: with `cosign verify` (the signature must come from this
repository's release workflow at that version's tag), or else with `gh attestation verify` (GitHub CLI 2.49 or later).
Without either tool, or if verification fails, it refuses and says so. Dolos's own sensor is
still built locally.

Building locally stays the default: you run what you can read, and nothing is pulled from a
registry unless you choose to. Pulling the image is an internet step, like downloading the
model.

Upgrading from a version that ran as root: `./dolos` tells you once to hand `out/` and
`config/` back to their owner (`sudo chown -R ...`). The practice lab still runs its
attacker as root, so it can write next to its root-run sensors; that only affects the lab.

## Local LLM planner

A local model drives the whole run (`planner: llm`, the default): it chooses every step, the
sweep included.

**How it runs.** A local model is just a file of weights (3.3 GB for `qwen3.5:4b`, the default).
[Ollama](https://ollama.com) loads that file and serves it over HTTP on your own machine; Dolos
talks to that endpoint, and nothing leaves the host. You download the model
once with `make lab-llm-pull` (or `./dolos llm-pull`), the only step that uses the internet.
After that `PLANNER=llm` starts Ollama for you. The model never runs anything itself. It works
towards goals (map the hosts, identify the services, find the domain, learn what is exposed
without credentials, rank the targets), not a port-to-tool script. Each turn it sees what is
known so far and what its last steps returned, including what the cage refused and why, and
**proposes one step** as JSON: an action, its parameters and a short thought, and, if it can,
the goal the step serves, the earlier steps it builds on and what it expects. The cage runs it
or refuses it, and the loop repeats until the model says it is done or its budget
(`llm.max_steps`) runs out. Then it orders the routes the fixed rules found, with one sentence
each on why; that is all the text it adds to the report.

One `port_scan` can cover up to 32 hosts (`targets`), each checked against the scope by the
cage. Before its first follow-up, every live host must have had a port scan: a follow-up
proposed earlier goes back to the model with the hosts still to scan. If the budget runs out
first, the scripted planner scans the rest, and the report says that it did. A host that was
never port-scanned shows as *not port-scanned* in the results, never as *no open ports*.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#11283B", "primaryTextColor": "#FFFFFF", "primaryBorderColor": "#11283B", "lineColor": "#5C7A99", "fontFamily": "monospace"}}}%%
flowchart LR
    G["goals +<br/>what is known"] --> L
    L["local model<br/>via Ollama<br/>(on your machine)"] -->|"proposes one step:<br/>action · params · thought"| C
    C{"cage:<br/>allowed &<br/>in scope?"}
    C -->|yes| R["run the action"]
    C -->|"no"| X["refuse<br/>+ audit"]
    R -->|what the step found| L
    R -->|telemetry| D["detections"]

    classDef zone fill:#F4F7FA,stroke:#11283B,stroke-width:2px,color:#11283B
    class C zone
```

Every run uses the local model. The scripted planner only drives the practice lab's fixed
test scenarios (`config/lab.yaml`, CI, `pta eval-agent` comparisons) and takes over when the
model gets stuck.

```bash
make lab-llm-pull          # once: download the model (qwen3.5:4b, 3.3 GB); the only step that uses the internet
make demo                  # the whole demo with the local model choosing every step
make lab-llm               # or only the scenario, on a running lab
```

```text
[  20s] ping_sweep         10.66.2.8/29  I need to discover which hosts in the scope are live before I can scan them ...
[  44s] port_scan          10.66.2.10    I have identified four live hosts but have not yet scanned their ports. ...
[ 356s] service_detect     10.66.2.13    The port scan revealed several services (DNS, Kerberos, LDAP, etc.) but without product/version details. ...
[ 390s] ldap_query         10.66.2.13    I have identified 10.66.2.13 as a potential domain controller due to its open DNS (53), Kerberos (88), and LDAP (389) ports. ...
[ 559s] kerbrute_userenum  10.66.2.13    I have identified the domain controller at 10.66.2.13 and the AD domain 'dolos.lab'. The next most valuable step is to enumerate users ...
[ 639s] smb_enum           10.66.2.13    ... perform null-session enumeration on this host to discover more users, groups, and potentially shared resources ...
[2072s] smb_enum           10.66.2.10    ... enumerate local users on the web server (10.66.2.10) using SMB null sessions ...
```

Steps from a real run of the default model, `qwen3.5:4b`, taken from its audit log, with the
thoughts shortened. It found the four hosts, worked out from the open DNS, Kerberos and LDAP
ports that .13 is the domain controller, confirmed the domain over LDAP, and then enumerated the
users with the domain it had learned itself. Every step was its own choice. It also made a small
model's mistakes: 8 of its answers were no usable step (mostly steps it had already taken, which
Dolos turned away), and near the end it tried SMB on the web server, which has none. The run
took 36 minutes on 4 CPU cores. If a model gets stuck, the scripted planner takes over; the
report tells you which planner chose each step.

### Choosing a model

You choose the model, to match the machine you give it. `./dolos init` looks at the memory, CPU
cores, GPU and free disk space, advises the best fit, and offers to download your choice.

**Which machine to give it.** Pick the row that matches what you want, and size the VM to it:

| Setup | Cores | Memory | GPU | Disk | Model | What to expect |
|---|---|---|---|---|---|---|
| AI on a small VM | 4 | 8 GB | none | 40 GB | `qwen3.5:4b` | about a minute and a quarter per step: a lab run took up to 38 minutes |
| AI on a larger VM | 4 to 8 | 16 GB | none | 50 GB | `qwen3.5:9b` | about two and a half minutes per step: in the realistic lab every run reached the one-hour limit after 25 or 26 of its 30 steps |
| **Best value** | 4 to 8 | 16 to 32 GB | NVIDIA, 16 GB (such as a T4) | 64 GB | `qwen3.5:9b` or `gemma4:12b` | a few seconds per step |
| Strongest | 8 or more | 32 GB or more | NVIDIA, 24 GB (such as an A10 or RTX 4090) | 100 GB | `qwen3.5:27b` | the best planning |

- **No GPU? That is fine, it just takes longer.** Dolos runs the AI on a plain CPU as well, with
  the same model making the same choices; every step simply waits longer for it. Start the
  run and let it work; on a real network, with more hosts than our lab, plan for an hour or
  more. A GPU only makes it faster. The CPU times are what the models took on 4 cores in our
  lab; the GPU rows are our estimates, as we have not run Dolos on a GPU yet.
- **Disk** covers the operating system, the Docker images (Ollama alone is about 8.5 GB, the
  Kusto emulator 4.7 GB) and the model, with room for logs and reports.
- **Memory** is for the whole VM. The model takes most of it: `qwen3.5:9b` used about 7.5 GB
  on a CPU.

**The models.** The advice `./dolos init` gives, per model:

| Model | Download | Without a GPU | With a GPU | Good for |
|---|---|---|---|---|
| `qwen2.5:3b` | 1.9 GB | 6 GB memory | 4 GB | the smallest VM; the script often takes over halfway |
| `qwen3.5:4b` | 3.3 GB | 8 GB memory, 2 cores | 6 GB | the default: found 86 to 90% of the realistic lab, more than the script |
| `qwen3.5:9b` | 6.6 GB | 16 GB memory, 4 cores | 8 GB | a VM with 16 GB; steadier (90% of the realistic lab in every run), but slower |
| `gemma4:12b` | 8 GB | not advised | 12 GB | a mid-range GPU |
| `qwen3.5:27b` | 17.5 GB | not advised | 24 GB | a large GPU |
| `qwen3.5:35b` | 22.1 GB | 40 GB memory, 8 cores | 32 GB | a large server, also without a GPU |

The advice is not a limit: pick another one and you only get a warning. Switch at any time. This
changes one line in `config/scope.yaml` and offers the download:

```bash
./dolos model                 # shows the list, with the advice for this machine
./dolos model qwen3.5:9b      # or name one directly
```

- **What we tested.** We ran the models below in the easy practice lab, on 4 CPU cores without
  a GPU. `pta eval-agent` scores each run against what the lab holds:

  | Planner | Runs | Found | Found by the model itself | Time per run |
  |---|---|---|---|---|
  | script (no AI) | 2 | 100% | - | 2 minutes |
  | `qwen3.5:4b` | 2 | 100% | 96 to 100% | 18 to 37 minutes |

  This lab is easy: every fact is behind a common port and a fixed follow-up, so a model and
  the scripted baseline both find all of it, and it cannot tell them apart. It checks that the
  model can drive a whole run. In one run `qwen3.5:4b` found everything by itself: every host
  and open port, the domain and its controller, all five users and the share, without running
  a step twice or guessing the domain. In the other it got stuck after 18 steps with 96% found,
  and the script did the rest. The comparison of models, `qwen3.5:4b` against `qwen3.5:9b`,
  is in the [realistic scenario](#practice-lab), which does tell them apart. Time per run
  depends on the hardware (see *Without a GPU* below), not on the quality of the choices.
  `qwen2.5:3b` was only measured with an earlier version of Dolos, where it kept getting
  stuck and the script did much of its work. The larger models are not tested yet; their
  memory and core figures are our estimates.
- **Any local model works** if Ollama can serve it with structured output. Models that run in
  Ollama's own cloud are refused: scan results stay on your machine.
- **GPU.** With an NVIDIA driver and the NVIDIA Container Toolkit on the host, `./dolos` gives
  the model the GPU by itself (`DOLOS_GPU=0` turns that off). We have not tested this on a GPU
  machine yet.
- **Without a GPU** every step waits for the model: one to one and a half minutes on 4 cores,
  about two and a half with `qwen3.5:9b`. If an answer takes longer than `llm.timeout_s`
  (default 1200 seconds), the script takes over.
- **In the practice lab** the model is set in `config/lab-llm.yaml`. Change it there, download
  it with `MODEL=qwen3.5:9b make lab-llm-pull`, and run `make lab-up` to rebuild the image.

### Good to know

- **Local and isolated.** In the lab Ollama runs at `10.66.2.200` on the internal lab
  network, with no route to the internet; Zeek ignores its traffic, which is not recon. In your
  own network it listens on
  `127.0.0.1:11434` only.
- **Contained.** The model only proposes. Each step goes through the cage like any other:
  unknown actions, wrong parameters, targets outside the scope, excluded hosts and hosts the
  operator skipped at the approval are refused and audited, with the model's thought as
  `thought`. While the model drives, the scripted planner proposes nothing: every step that
  ran was the model's choice.
- **Untrusted input.** Service names, versions and script output come from the scanned hosts
  and could contain text aimed at the model. They are cleaned, cut short and marked as data in
  the prompt. A model that still obeys such text can do no more than the read-only actions
  inside the scope.
- **Finds other gaps.** A model takes other paths than the script. If it reads an SSH host
  key only once, that is too little for `ssh_fingerprinting` (three failed handshakes), and
  the report lists T1595.002 as a blind spot: a real gap in the rule set.
- **Falls back.** If the model cannot be reached or keeps giving unusable answers
  (`llm.max_invalid` in a row), the scripted planner takes over from what is known, and the
  results and the audit log say so, and at which step.
- **Context window.** The prompt grows with what the run finds. `llm.num_ctx` (default 16384
  tokens) sets how much the model reads at once; raise it for large scopes, at the cost of
  memory. If a prompt still does not fit, Dolos asks once more with a shorter step history
  before the script takes over, and the audit log records that as `context_trimmed`.
- **Hardware.** It runs on a CPU: on 4 cores, each step takes the model a while to choose.
  The Ollama image is large (about 8.5 GB), and the [model](#choosing-a-model) comes on top.

## Practice lab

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
> set as `ACCEPT_EULA` in [`lab/docker-compose.yml`](lab/docker-compose.yml). Remove the `kusto`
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
([`lab/facts-services.yaml`](lab/facts-services.yaml)) counts what was found.
`PLANNER=llm make lab-services` runs the same with the local model.

**A fourth scenario: a realistic office, and the comparison.** In the scenarios above every
fact sits behind a common port and a fixed follow-up, so the scripted baseline and the model
find the same. `make lab-realistic` (10.66.2.33 to .42) is built like a real small office:
mostly devices of no interest (workstations, a camera, a printer that must be left alone),
two file servers, and two services that no default scan finds, because they listen outside
nmap's top 1000 ports. Only reading a result gives them away: the intranet's page title names
the finance app on another host, and a NAS's front page names its administration port. The
rules were set before measuring: both planners get the same lab and the same 30 steps; the
facts file ([`lab/facts-realistic.yaml`](lab/facts-realistic.yaml)) counts every fact,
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

### Telemetry pipeline

Every sensor log is normalized to Microsoft Sentinel's
[ASIM](https://learn.microsoft.com/azure/sentinel/normalization) schemas and written to the
native ASIM tables. The detections read them through Sentinel's ASIM parsers (see
[Detections](#detections)), so they run unchanged in Sentinel:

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
Dolos Zeek script ([`deploy/zeek/field.zeek`](deploy/zeek/field.zeek), the same block as in
the lab) switches them on for ports 111, 635, 2049 and 20048 and writes `rpc.log`.

`pta normalize` writes the rows as JSON Lines (`out/asim/<table>.jsonl`); `pta load-kusto`
loads them into the local [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview).
Kusto sits on its own Docker network: the attacker container cannot reach it (the smoke test
checks this).

## License

Copyright 2026 [Security Assist](https://securityassist.nl/). Licensed under
[Apache-2.0](LICENSE); see [NOTICE](NOTICE). Security problems: see [SECURITY.md](SECURITY.md).
Changes per release: [CHANGELOG.md](CHANGELOG.md). Contributions are welcome: see
[CONTRIBUTING.md](CONTRIBUTING.md) (commits are signed off under the DCO) and the
[Code of Conduct](CODE_OF_CONDUCT.md). To cite Dolos, use [CITATION.cff](CITATION.cff).

---

<div align="center">

### Developed by Security Assist

<a href="https://securityassist.nl/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/security-assist-logo-white.png">
    <img src="assets/security-assist-logo.png" alt="Security Assist logo" width="120">
  </picture>
</a>

**Security Assist B.V.** · Amsterdam

[![Website](https://img.shields.io/badge/securityassist.nl-11283B?style=for-the-badge)](https://securityassist.nl/)
[![Purple Teaming](https://img.shields.io/badge/Purple%20Teaming-6A1B9A?style=for-the-badge)](https://securityassist.nl/diensten/purple-teaming/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/arnoud-smit-162279b2)
[![Medium](https://img.shields.io/badge/Medium-000000?style=for-the-badge&logo=medium&logoColor=white)](https://medium.com/@a.smit_47799)

[Services](https://securityassist.nl/diensten/) · [Knowledge base](https://securityassist.nl/kennisbank/) · [Contact](https://securityassist.nl/contact/)

</div>
