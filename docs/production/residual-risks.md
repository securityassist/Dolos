# Residual risks

What remains after the safeguards. Each risk needs an owner who accepts it, or a further
measure. Likelihood and impact are the maintainer's estimate for a typical office network;
reassess them for yours.

| # | Risk | Likelihood | Impact | Measures in place | Further measure | Owner |
|---|---|---|---|---|---|---|
| R1 | **A fragile device is disrupted** by the first port scan, before the cage recognizes it (old printers, embedded devices, OT on ports other than the eleven the guard knows). Every port scan also checks those eleven ports, so a PLC on Modbus, S7 or EtherNet/IP alone is recognized; the probes of that first scan still reach it. A UDP scan never comes before it. | Low | Medium to high in OT environments | `-T3` ceiling; fragile-port guard and its check on every port scan; exclusions; staffed window; approval step (`environment: test`: `-T4`, no window) | Exclude OT networks and known fragile hosts entirely; run the first time with a system owner present | Authorizer |
| R2 | **An allowed action upsets a service** (an SMTP server rate-limits, an account-lockout monitor reacts to user enumeration). User enumeration never sends a password, so it cannot lock an account. | Low | Low | Bounded lists (23 names), pacing between invocations | Inform service owners in the window | Operator |
| R3 | **The SOC mistakes a real intrusion for Dolos**, or escalates Dolos as an incident. | Low | Medium | Source address and window shared; `dolos siem` finds only the run's alerts | Runbook step 4 | SOC lead |
| R4 | **The Dolos host is compromised or its output stolen**: the output maps weak spots, lists possible attack paths and holds account names. | Low | High | Unprivileged, read-only container; local-only services; `out/` owner-only; retention | Host hardening, restricted login, disk encryption, scheduled purge | Host owner |
| R5 | **Supply-chain compromise** upstream of the pins, or of a Debian package (verified by signature, not by pinned hash). | Very low | High | Digests, hashed lockfile, SHA-checked binaries, pinned Actions, SBOM, image scan, Dependabot reviewed through CI | Review Dependabot updates before merging; rebuild from a reviewed commit. The signed release image only proves it came from the release workflow: where that is not enough, build locally (the default) | Maintainer |
| R6 | **The audit log is rewritten** by someone with write access to the host. The hash chain shows edits but is not keyed. | Very low | Medium (evidence value) | Hash chain and head file, `verify-audit` | Forward the audit log to the SIEM or write-once storage after each run, and record the head that `verify-audit` prints in the change ticket | Operator |
| R7 | **An operator runs Dolos without proper authorization**, or with a wrong scope. | Low | High | Authorization, reference and period required; recorded in every run | Separate authorizer and operator; review the config against the ticket; restrict host access | Authorizer |
| R8 | **The AI model makes poor choices**: misses findings or wastes steps. It cannot widen what is possible, and it writes no facts into the report: its summary sentences are dropped when they name anything not in the findings. | Medium | Low | Cage; step and time limits; scripted fallback; grounded summary | Compare the model with the scripted test scenario in the practice lab (`pta eval-agent`) before relying on it | Operator |
| R9 | **Project maturity**: one maintainer, no independent audit yet, Splunk and Elastic paths tested only by unit tests and Sentinel only in its local emulator. | Present | Medium | Tests, CI, this documentation | Independent code review or penetration test; a second reviewer with branch protection; pilot in a test segment first | CISO |
| R10 | **Detections differ in your SIEM** from the lab (other parsers, fields, thresholds). | Medium | Low | Rules run against real lab telemetry; thresholds as `let` at the top | Run each query in your own workspace before enabling it | SOC lead |
| R11 | **The chain numbers are incomplete or skewed**: the logged, ingested and alerted delays come from what your SIEM export carries, and a table that stores no ingestion time or a clock that is off shifts them. The practice lab does not measure ingestion at all. | Medium | Low | Numbers reported as measured, never judged; missing columns shown as missing | Check the source clocks (NTP) and that the export holds the time columns before drawing conclusions | SOC lead |
| R12 | **Assumed-breach mode logs on with a supplied account** (off by default): the account's password is on the host, and a too-privileged account reads more of the directory than needed. The reads stay read-only. | Low | Medium | Off by default; engagement must acknowledge it; password read from a file and never stored or logged; a separate registry, so the default set is unchanged; fixed read-only reads | Supply a dedicated low-privileged account, keep the password file owner-only, rotate it after the engagement, and tell the identity team the window | Authorizer |

## Suggested acceptance path

1. Pilot in a test segment with the approval step on and the system owners informed.
2. Independent review of the code and the deployment (R9).
3. Production in a staffed window, with exclusions agreed and the SOC informed.
4. Reassess this register after the first three production runs.
