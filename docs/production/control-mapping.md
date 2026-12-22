# Control mapping

For auditors and compliance officers. Two questions are answered separately:

- **Dolos as a control:** how running Dolos helps your organization meet a requirement (it
  tests whether monitoring detects reconnaissance).
- **Dolos as a system:** how Dolos itself meets the requirements that apply to any tool you
  bring into the network.

*Type* says whether a measure is enforced in **code** (and tested), or is a **procedure**
your organization carries out, with this repository supplying the means.

## NIS2 (Directive (EU) 2022/2555), Article 21(2)

| Measure | Dolos as a control | Dolos as a system | Evidence | Type |
|---|---|---|---|---|
| (a) Risk analysis and security policies | Shows, per ATT&CK technique, whether reconnaissance is detected: input for the risk analysis | Threat model, residual risk register | [threat-model.md](threat-model.md), [residual-risks.md](residual-risks.md) | Procedure |
| (b) Incident handling | Tests detection, the first step of incident handling; `dolos compare` shows what the SOC saw | Runbook covers incidents caused by or affecting Dolos | `out/report.md`, `out/compare.md`, [runbook](operations-runbook.md) | Code + procedure |
| (d) Supply chain security | | Images by digest, hashed lockfile, SHA-checked binaries, Actions by commit, SBOM, image scan, Dependabot; the optional release image is signed (cosign, keyless) with attested build provenance and verified by `./dolos` before use | `tests/test_supply_chain.py`, CI | Code |
| (e) Security in development and maintenance, vulnerability handling and disclosure | | Tests and lint on every push, vulnerability audit, disclosure policy | CI, [SECURITY.md](../../SECURITY.md) | Code + procedure |
| (f) Assessing the effectiveness of risk-management measures | **The main purpose of Dolos**: a repeatable test of detection effectiveness, with a report of blind spots | | `out/report.md` per run | Code |
| (i) Access control, asset management | Inventories hosts, services and exposed accounts as seen by an intruder | Dashboard on 127.0.0.1 with token; container unprivileged | `tests/test_dashboard.py`, `tests/test_supply_chain.py` | Code |

## ISO/IEC 27001:2022, Annex A

| Control | Dolos as a control | Dolos as a system | Evidence | Type |
|---|---|---|---|---|
| 5.21 ICT supply chain | | Pinned and verified components; SBOM | `tests/test_supply_chain.py`, CI artifact | Code |
| 5.24-5.26 Incident management | Tests detection and triage | Runbook "If something breaks" | [runbook](operations-runbook.md) | Procedure |
| 5.31 Legal and contractual requirements | | Authorization with reference and period; engagement checklist | `src/pta/config.py`, [client-engagements.md](client-engagements.md) | Code + procedure |
| 5.34 Privacy and protection of PII | | Data minimisation, retention, local only | [data-protection.md](data-protection.md), `src/pta/retention.py` | Code + procedure |
| 5.35 Independent review | | Not yet done: see R9 | [residual-risks.md](residual-risks.md) | Open |
| 8.2 Privileged access rights | | No root; all capabilities dropped except `CAP_NET_RAW` on nmap | `deploy/docker-compose.yml`, `tests/test_supply_chain.py` | Code |
| 8.5 Secure authentication | | Dashboard token, compared in constant time; Host and Origin checks | `src/pta/dashboard/server.py`, `tests/test_dashboard.py` | Code |
| 8.8 Management of technical vulnerabilities | Finds exposed services and versions, null sessions, anonymous LDAP, open zone transfers, default SNMP communities; each route's fix cites ATT&CK mitigations, CIS Controls v8.1 safeguards and Microsoft settings (`REFERENCES` in `src/pta/planner/paths.py`) | Vulnerability audit and image scan in CI | Run results; CI | Code |
| 8.9 Configuration management | | Config can only narrow where Dolos looks; unknown keys refused; validated before use | `src/pta/config.py`, `tests/test_policy.py` | Code |
| 8.10 Information deletion | | `retention_days`, `dolos purge` | `src/pta/retention.py`, `tests/test_policy.py` | Code + procedure (schedule it) |
| 8.12 Data leakage prevention | | Nothing leaves the host; cloud models refused; services on 127.0.0.1 | [threat-model.md](threat-model.md) T5 | Code |
| 8.15 Logging | | Hash-chained audit log of every proposal, allowed or refused, with authorization and policy | `src/pta/cage/audit.py`, `pta verify-audit` | Code |
| 8.16 Monitoring activities | **Tests that monitoring works**, technique by technique; ships the detections (Sentinel KQL and Sigma) | | `detections/`, `detections/sensor/`, `out/report.md` | Code |
| 8.20 Network security | Shows what an intruder can learn from inside the network | Sensor records only Dolos's own traffic | `src/pta/setup_wizard.py` (`sensor_filter`) | Code |
| 8.25, 8.28 Secure development and coding | | Typed parameters, no shell, allowlisted binaries, lint with security rules (ruff `S`), tests | `pyproject.toml`, `tests/` | Code |
| 8.29 Security testing | A repeatable test of detection in acceptance and production | | Scorecard, report | Code |
| 8.32 Change management | | Each run tied to a change reference and a period | `authorization.reference` | Code + procedure |
| 8.34 Protection of information systems during audit testing | | Tests agreed with management (authorization), in a window, read-only, rate-limited, fragile devices skipped, emergency stop | `src/pta/cage/policy.py`, [runbook](operations-runbook.md) | Code + procedure |

## BIO (Baseline Informatiebeveiliging Overheid)

The BIO follows the structure of ISO/IEC 27002. For the BIO based on the 2022 edition, the
ISO numbers above apply directly; check the government-specific measures
(*overheidsmaatregelen*) of the BIO version your organization uses. Points that matter in
particular for public bodies:

| Theme | How Dolos meets it | Type |
|---|---|---|
| Data stays within the organization, no foreign cloud | Everything runs on one host in your network; the AI model is local; no external service is contacted while running | Code |
| Logging and its protection | Audit log with hash chain; forward to the SIEM for retention and protection | Code + procedure |
| Testing of operational systems only with permission and planning (8.34) | Authorization, window, period, approval step, emergency stop | Code + procedure |
| Retention periods | `retention_days`; align with your archive and privacy rules | Code + procedure |
| Supply chain and open-source components | Apache-2.0 source, pinned components, SBOM per release, signed optional release image; contributions signed off under the DCO | Code |

## GDPR (AVG)

| Article | How | Evidence | Type |
|---|---|---|---|
| 5 Principles | Purpose limitation, data minimisation, storage limitation, confidentiality | [data-protection.md](data-protection.md) | Code + procedure |
| 6 Lawful basis | Legitimate interest or public task, to be confirmed by the DPO | [data-protection.md](data-protection.md) | Procedure |
| 25 Data protection by design and by default | Production default, local model, sensor filter, minimised parsing | `src/pta/config.py`, `src/pta/planner/observe.py` | Code |
| 28 Processor | Data processing agreement when Security Assist runs Dolos | [client-engagements.md](client-engagements.md) | Procedure |
| 30 Records of processing | Suggested entry | [data-protection.md](data-protection.md) | Procedure |
| 32 Security of processing | Threat model and the controls above | [threat-model.md](threat-model.md) | Code + procedure |
| 35 DPIA | Screening and recommendation | [data-protection.md](data-protection.md) | Procedure |
