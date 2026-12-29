# How Dolos Recon works


## Why

SOC teams have almost no real examples of AI-driven attacks to test their detections against.
Classic adversary-simulation tools fire fixed, recognizable test sequences. An AI agent behaves
differently: bursty, improvising, at machine speed with pauses while it "thinks". Dolos
produces that behaviour safely and repeatably, and gives you the detections with it.

### Sovereign by design

Dolos runs entirely on your own machine. By default, nothing about your network leaves it.

- **No cloud AI.** The [LLM planner](llm-planner.md) is an open-weights model served by
  Ollama on your own machine; in the lab it has no route to the internet at all. The client
  refuses any model endpoint that is not this host, a private address or a container name. No
  prompt, scan result or log line is ever sent to an AI provider.
- **No cloud analytics.** Telemetry is normalized and read on this host.
- **No lookups through your resolver.** Every nmap command runs with `-n`, so nmap never asks
  this host's resolver (which may be a public one) for the names of internal addresses. Only
  `reverse_dns_sweep` resolves names, and only at the DNS server in scope that it names.
- **Isolated lab.** The practice lab runs on a Docker `internal` network with no route to your
  LAN or the internet.
- **You decide what leaves.** Today nothing about your network leaves the host. The only
  outbound path planned is an optional sink that sends normalized telemetry to *your own*
  Sentinel workspace, off unless you configure it. It is not built yet, so the config refuses
  `sink: sentinel`.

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
([Why the agent took each step](features/report.md#why-the-agent-took-each-step)). It ends by
putting the [routes to close](features/report.md#close-these-routes) that the fixed rules found in order, with one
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
→ [See exactly how the model drives, and how to start it](llm-planner.md), or
[choose a model](llm-planner.md#choosing-a-model).

## Architecture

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
4. **Report.** On your own network, Dolos reads its sensor's logs and reports per technique
   whether it was on the network. Whether your SOC saw it comes from your own SIEM, with
   [`dolos compare`](features/siem-matching.md).
5. **Detect (practice lab only, as drawn above).** The logs are mapped to Microsoft Sentinel's ASIM
   schemas and loaded into a local Kusto emulator, the same KQL engine Sentinel runs on. The
   bundled KQL detections run against that data, so each rule is checked before you import it.

### How the boundary is enforced

The planner may *propose* anything. Only the execution layer can run something, and it
accepts a proposal only when all of these hold:

| Layer | What it guarantees |
|---|---|
| **Fixed action registry** ([`src/pta/cage/actions.py`](../src/pta/cage/actions.py)) | A closed set of 35 actions: 34 read-only reconnaissance actions, `ping_sweep`, `port_scan`, `udp_scan`, `service_detect`, `vuln_scan`, `nse_safe`, `http_probe`, `smb_list_shares`, `dns_srv_lookup`, `dns_zone_transfer`, `web_fingerprint`, `web_content_scan`, `wordpress_enum`, `smb_enum`, `ldap_query`, `kerbrute_userenum`, `smtp_user_enum`, `nfs_list_exports`, `snmp_query`, `passive_discovery`, `reverse_dns_sweep`, `cldap_ping`, `rpc_endpoint_enum`, `password_policy_discovery`, `domain_trust_enum`, `adcs_endpoint_discovery`, `tls_cert_inspect`, `db_fingerprint`, `rdp_fingerprint`, `vpn_ike_fingerprint`, `container_api_probe`, `rsync_module_list`, `tftp_probe`, `ipv6_discovery`, and the [log marker](features/log-marker.md) (`log_marker`), which no planner can choose. Nothing else exists; adding one is a code change, reviewed and fingerprinted. The opt-in [assumed-breach mode](features/assumed-breach.md) adds two credentialed actions from a separate registry, so this default set and its fingerprint are unchanged. |
| **Strict typed parameters** | Every parameter is an IP literal, a bounded integer, or a value from a fixed list (e.g. named safe NSE scripts, fixed HTTP paths, the bundled word and user lists). The one name, a domain, must be a plain lowercase DNS name. The only SNMP community is `public`. No free-form string ever reaches a command line, and no shell is ever used. |
| **Scope check** | Every target must be inside the configured scope: private IPv4 only, no wider than /16, no hostnames. |
| **Binary allowlist** | The executor starts only the arsenal's pinned tools (`nmap`, `curl`, `smbclient`, `rpcclient`, `httpx`, `ffuf`, `ldapsearch`, `kerbrute`, `dig`), and the attacker image ships no others. |
| **Config cannot widen anything** | The config file can only narrow *where* the simulator looks. It has no field for tools or flags, and unknown keys are rejected. |
| **Hash-chained audit log** | Every proposal, allowed or denied, is logged with a timestamp. The log records the SHA-256 of the registry in force. Removing or editing a line breaks the chain, and a head file next to the log (the record count and the last hash) shows an edited last line or lines cut off the end (`pta verify-audit`). The chain is not keyed: copy the head it prints somewhere the Dolos host cannot write. |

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
- **Reconnaissance only.** No exploitation and no code on a host. By default no credentials
  either: it tests whether you notice an intruder looking around, not whether your EDR catches
  malware or what an attacker does after logging in. The one exception is the opt-in
  [assumed-breach mode](features/assumed-breach.md), which reads Active Directory with one account
  you supply; it is still read-only.
- **Dolos's own sensor is not your SOC.** It shows that a step was on the network. Whether your
  real SIEM catches the run is a separate check:
  [`pta compare`](features/siem-matching.md).
- **Rule thresholds are starting points.** Several are set for the small lab; raise them for a
  real network.
- **Not every technique is visible to an endpoint-heavy Sentinel.** Defender for Endpoint sees
  network traffic only on onboarded hosts, so scans of printers, switches and unmanaged servers
  stay out of view. Twelve of the 21 rules need a network sensor or web server log of their
  own; where you have none, a [canary or decoy](features/detections.md#where-no-log-source-can-see-it-deception) is
  the better answer.
- **Dolos's own network sensor records IPv4 only.**
- **A small local model can make poor choices.** If it gets stuck, a scripted planner
  finishes the run and the report says so.
