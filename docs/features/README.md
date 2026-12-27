# Features

Each feature has its own page. This overview says in one paragraph what each one does.

## What a run does

**[What a run does](scenario.md).** One scenario, `subnet_recon`, covers every network. The
agent finds the live hosts, then looks at each service it finds: web servers, file shares,
the Active Directory domain, mail, SNMP and DNS. It never logs in.

**[Pace: fast to low-and-slow](pace.md).** Choose how fast a run moves, from a burst at
machine speed to minutes or hours between probes. A slow run shows at what pace your
detections stop seeing it.

## What you learn about your network

**[The report](report.md).** A work list, not a description. Part 1 shows what an attacker
learns: the hosts, the network segments and the routes to close. Part 2 shows what your SOC
would have seen. Every step says why the agent took it.

**[Known exploited vulnerabilities](known-exploited.md).** `vuln_scan` reads the software
versions nmap identifies and compares them with a local copy of the CISA KEV list. Nothing is
exploited or probed. The match is strict, with four possible outcomes.

**[Where to place a decoy](decoys.md).** The report names the three places where a decoy pays
off most: the places the attacker actually came, picked one at a time.

## What your SOC sees

**[Detections](detections.md).** 21 Microsoft Sentinel rules that read your logs through
ASIM, and Sigma versions for other SIEMs. The page also says where the rule pack falls short,
and at what pace the rules go blind.

**[Matching a run with your SIEM](siem-matching.md).** Run one query in your SIEM, export the
result and run `./dolos compare`. You see per technique what your SOC saw of what the AI did,
and where a detection is missing.

**[The log marker](log-marker.md).** At the end of a run, Dolos sends one harmless, unique
string, such as `dolos1450a76f81b4`, to a few web and DNS servers it found. Search your SIEM
for it and you see which log sources actually arrive. When a technique was missed, `compare`
then tells you whether to check the rule or the log collection. The marker is not an attack
technique: it is kept out of every count, and the AI can never choose it.

**[Assumed breach](assumed-breach.md).** Off by default. Given one ordinary account you supply,
Dolos reads Active Directory the way an intruder would after phishing a user: the privileged
group members and the kerberoastable accounts. It is the one exception to "Dolos uses no
credentials", and it is still read-only. In this mode the log marker also sends one failed logon
with a name that does not exist, so you can check whether your domain controller's authentication
log reaches your SIEM.

## Following a run

**[The dashboard](dashboard.md).** A local web page with the same controls as the CLI: the
configuration, a start button, every step with its reason, the approval of the scan results,
the full report and an emergency stop.
