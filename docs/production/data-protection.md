# Data protection (GDPR / AVG)

For the data protection officer (in Dutch organizations the *functionaris
gegevensbescherming*) and the privacy officer. This document describes what Dolos processes;
your organization decides on the lawful basis, records the processing and, if needed,
carries out the DPIA. It is not legal advice.

## What a run processes

Dolos looks at systems, not at people. Some of what it learns about systems is still personal
data, because it can be linked to a person:

| Data | Where it comes from | Personal data? | Stored in |
|---|---|---|---|
| IP addresses and host names of servers | Ping sweep, port scan, DNS, NTLM banners | Usually not; can be for a workstation used by one person | Audit log, results, report, sensor logs |
| **Account names** (e.g. `j.smith`, `a.jansen`) | Kerberos, SMB, LDAP and SMTP user enumeration, WordPress author pages | **Yes**: they identify employees | Audit log (the run's findings), results |
| Names in shares, exports and web page titles | SMB share list, NFS exports, HTTP titles | Sometimes (a share called `home-jdevries`) | Audit log, results |
| Possible attack paths | Derived from the rows above by fixed rules | No: they count accounts and never name them, but share names can appear | Audit log, results, report |
| Network metadata of Dolos's own traffic | The Zeek sensor, filtered to the Dolos host's own address | No user traffic: only Dolos's scans and the answers to them | `out/field/zeek/` |
| **Device names announced on the link** (e.g. `iPhone-van-Jan`) | The sensor's name packets (mDNS, LLMNR, NBT-NS, multicast and broadcast only), read back by `passive_discovery`; on by default, `segments.passive: false` turns it off | **Sometimes**: a device name can hold a person's name | Sensor log (`dns.log`); results and audit log keep only names of in-scope, not excluded addresses |
| Host names in certificates and PTR records | `tls_cert_inspect`, `reverse_dns_sweep` | Usually not; can be for a workstation used by one person | Audit log, results |
| IPv6 addresses that answer on the link | `ipv6_discovery`, opt-in (`segments.ipv6`) | Usually not | Audit log, results |
| Software versions and the known exploited CVEs they match | `vuln_scan`: nmap version detection, then a lookup in the local KEV list | No | Audit log, results, report |
| **Privileged-group members and kerberoastable accounts** (account names) | Assumed-breach mode only (`ad_admins`, `ad_spn_accounts`), read with the supplied account | **Yes**: they identify employees | Audit log, results, report |

Assumed-breach mode (off by default) reads more account data than an ordinary run: the members of
the privileged groups and the accounts that carry a service principal name. These are account
names, the same category as above, but tied to a role (an administrator, a service account). It
needs one account's password, which Dolos reads from a file and never stores: the supplied
password is not processed into the output (see [assumed breach](../features/assumed-breach.md)).
Choose a low-privileged account, so the mode reads the least.

What Dolos does **not** process: passwords or hashes (it never asks for, tries or stores one; the
assumed-breach account's password is read from a file and never written to the output), the
content of files or mail (it never opens a share, mounts an export or sends a message), and
other users' traffic (the sensor's capture filter only admits traffic to or from the Dolos
host, plus the name announcements devices send to everyone on the link when passive discovery
is on). From those announcements no user name is ever kept, nor the names a device merely asked
for: only a host name tied to an in-scope, not excluded address. The raw sensor log falls
under `retention_days` and `dolos purge` like the rest.

Dolos does not look up, combine or enrich account names with other sources. The user lists
it checks are fixed, bundled lists of common names
([`src/pta/arsenal/users/`](../../src/pta/arsenal/users/)); it does not harvest names from
the internet.

## Purpose and lawful basis

**Purpose:** testing whether the organization's security monitoring detects reconnaissance
by an intruder, so that detection gaps can be fixed. This is a security measure in the sense
of Article 32 GDPR.

**Lawful basis**, to be confirmed by your DPO:

- for most organizations, **legitimate interest** (Article 6(1)(f)): securing the network
  and the personal data in it. The balancing test is usually favourable because the data is
  limited to account names the systems already expose, nothing is combined or used against
  individuals, and the data is kept briefly;
- for public bodies, the **public task** (Article 6(1)(e)) together with the security
  obligations of the BIO;
- where Security Assist runs Dolos for a client, the client is the controller and Security
  Assist the **processor** (Article 28): a data processing agreement is required. See
  [client engagements](client-engagements.md).

## Principles, and how Dolos meets them

| Principle (Article 5) | How |
|---|---|
| Purpose limitation | Dolos can only do reconnaissance; the output is used to test detections. Using it to evaluate employees is not its purpose and should be excluded in the authorization. |
| Data minimisation | Only short values of a known shape are kept from target answers; free text is dropped. The sensor records only Dolos's own traffic. No passwords, no content. |
| Storage limitation | `retention_days` (default 90) and `dolos purge`. Schedule the purge, or run it after each engagement. |
| Integrity and confidentiality | Everything stays on one host in your network; nothing is sent out, and the AI model is local. `out/` is readable only by its owner. The audit log is hash-chained. |
| Accountability | Every run records who authorized it, under which reference, for which period, scope and policy. |

**Privacy by design and by default (Article 25):** production is the default environment;
the safeguards, the local model and the sensor filter cannot be switched off by
configuration.

## Where the data is

Only on the Dolos host, in `deploy/out/`. There is no transfer to third parties and no
transfer outside the EU: Dolos does not contact any external service while it runs. The only
internet access is at setup, to download the images and, optionally, the AI model, and
when you run `./dolos update-cve` to fetch the list of known exploited vulnerabilities. That
download is the same for everyone and names nothing of your network. If you
forward the audit log to your SIEM, that SIEM's own processing record applies.

## Records of processing (Article 30): suggested entry

| Field | Entry |
|---|---|
| Name | Reconnaissance simulation and detection testing (Dolos) |
| Controller | Your organization (or the client, when Security Assist runs it) |
| Processor | Security Assist, if it operates Dolos for you |
| Purpose | Testing security monitoring against intruder reconnaissance |
| Categories of data subjects | Employees and other account holders whose account names the scanned systems expose |
| Categories of data | Account names; host names and IP addresses that may relate to a person; names in share or export names |
| Recipients | The security team; the SOC; no external recipients |
| Transfers outside the EU | None |
| Retention | `retention_days`, default 90 days |
| Security measures | See the [threat model](threat-model.md) and [control mapping](control-mapping.md) |

## DPIA screening

A DPIA (Article 35) is required when processing is likely to result in a high risk. Against
the nine criteria of the European Data Protection Board (WP248), which the Dutch Autoriteit
Persoonsgegevens also uses:

| Criterion | Dolos |
|---|---|
| Evaluation or scoring of people | No |
| Automated decisions with legal or similar effect | No |
| Systematic monitoring | No: one run at a time, in a window, and the sensor records only Dolos's own traffic |
| Sensitive or highly personal data | No |
| Large scale | No: account names, at most a few thousand |
| Matching or combining datasets | No |
| Vulnerable data subjects | Employees are, in the EDPB's view, in a dependent position; this counts once |
| Innovative technology | Possibly: a local AI model chooses the steps (it does not process the data beyond choosing the next step) |
| Prevents data subjects from exercising a right or using a service | No |

At most two criteria apply: employees as data subjects, and arguably the AI model as new
technology. The EDPB says processing that meets two criteria will in most cases need a DPIA,
so Dolos is a borderline case. Our recommendation is a short DPIA when Dolos is first
introduced; the sections above provide its description of the processing, the necessity and
the measures. Your DPO decides.

## Rights of data subjects

Account names are kept only for the retention period and are not used to make decisions
about anyone. Requests for access or erasure can be met by searching `out/` for the name, or
by running `dolos purge --older-than 0 --yes` after the engagement.
