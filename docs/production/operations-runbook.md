# Operations runbook

For the people who run Dolos and the SOC that watches it. Commands are run from the `deploy/`
folder on the Dolos host.

## Roles

| Role | Who | Does |
|---|---|---|
| **Authorizer** | Owner of the network (CISO, IT manager; at a client: the client's named contact) | Approves the scope, the window and the period in writing; is named in `authorization.by` |
| **Operator** | The person running Dolos | Prepares the config, starts and watches the run, stops it if needed, hands over the report |
| **SOC contact** | Whoever triages alerts in the window | Knows the run is coming, and from which address; reports what was seen |
| **Host owner** | Whoever manages the Dolos host | Patches it, restricts access, encrypts its disk |

The operator and the authorizer are different people.

## Before a run

1. **Written authorization.** A change ticket (in your own network) or an engagement letter
   (at a client) that names the scope, the exclusions, the window, the period and the
   contacts. Its number goes in `authorization.reference`.
2. **Configure.** `./dolos init` asks for scope, exclusions, approval step, model, pace,
   authorization, reference, end date and window. Review `config/scope.yaml` against the
   ticket; `docker compose exec dolos pta check-config config/scope.yaml` validates it.
3. **Exclude what must not be touched.** The wizard excludes the Dolos host, and in production
   the gateway.
   Add critical servers, medical or industrial equipment, and anything the owner names. The
   cage also stops at any host that turns out to be a printer or industrial controller,
   but it can only recognize those by their ports; known fragile hosts belong in `exclude`.
4. **Inform the SOC.** Send the Dolos host's address, the window and the reference. Agree
   that alerts from that address in the window are triaged as the exercise, and that
   anything else is treated as real. Besides scans, the SOC may see bursts of PTR lookups at
   a DNS server, SAMR and Netlogon calls to domain controllers (password policy, trusts),
   endpoint mapper lookups and requests for `/certsrv/`: all from the Dolos host.
5. **Decide on traceroute.** Every report shows the network segments Dolos could see from
   its position, built from the scan's own results. `segments.traceroute: true` also
   traces the route to the hosts found, so the routers between segments show. The probes
   go only to hosts in scope, but the routers on the way answer them and may log it. It is
   off by default: turn it on only when the ticket or engagement letter agrees, and tell
   the network team.
6. **Keep the approval step on** (`approve_followups: true`) for the first runs in a
   network: you see the hosts and planned follow-ups before anything beyond the nmap scan
   happens, and can skip hosts. The run waits up to `approval_wait_s` (default 8 hours)
   for you; that wait does not count as run time. Approving after the scan window closed
   starts nothing: the cage refuses every step outside the window.
7. **Choose the pace.** `normal` suits a first run. `slow` and `crawl` (low and slow: 120
   seconds between probes) find the pace at which the rules go blind, but take hours: one
   100-port scan at `crawl` takes over three. Give such a run a scan window long enough to
   finish and `max_duration_s` up to 12 hours, and tell the SOC that the activity will be
   spread out. A tool still running when the window closes is stopped. A big network needs
   time at any pace: on a CPU, plan for about an hour per /24, up to 12 hours.
8. **Check the sensor.** `./dolos up` and `./dolos start` warn when Zeek cannot record (it
   cannot write its logs, or the host's address changed since `./dolos init`). A run without
   a recording sensor still maps the network, but its report cannot say what was visible on it.

## During a run

| Do | Command |
|---|---|
| Start (refused outside the period or the window) | `./dolos start` (`--pace slow` to override the config's pace) |
| Follow | `./dolos status`, `./dolos logs`, or the link from `./dolos dashboard` (127.0.0.1 only) |
| Replace the dashboard link, for example when an operator leaves | `./dolos dashboard --new-link` |
| Approve the follow-ups, optionally skipping hosts | `./dolos approve --skip-host 10.0.0.5` |
| **Emergency stop** | `./dolos stop` |

**Stop at once** when a system owner, the SOC or monitoring reports an outage or unusual
behaviour on a scanned host, when the scope looks wrong, or when in doubt. `./dolos stop`
kills the running tool with its whole process group and records `stopped=operator`. If the
host does not respond, `docker compose down` in `deploy/` stops everything.

The run stops by itself at its time limit (`max_duration_s`), its step limit, when the scan
window closes, or when the authorization period ends.

## After a run

1. **Report:** `./dolos report` (detections that fired, techniques that were detected, blind
   spots).
2. **What did the SOC see?** `./dolos siem` gives the query for your SIEM; export its result
   and run `./dolos compare export.csv` (for Elastic, add the telemetry export as a second
   file). `out/compare.md` also gives the chain per step: how long until the first log row,
   until ingestion and until the alert.
3. **Evidence:** `docker compose exec dolos pta verify-audit out/audit.jsonl` confirms the audit log is intact,
   and prints its head: the number of records and the hash of the last one. Write the head down
   in your change ticket: with it, nobody can later rewrite the log and its head file together
   unseen. If the
   audit log is evidence for an audit or a client, copy it to your SIEM or to write-once
   storage now: the hash chain shows edits, but it cannot stop someone with access to the
   host from rewriting the whole file.
4. **Hand over** the report and, at a client, the audit log, through the channel agreed in
   the engagement.
5. **Delete** what is no longer needed: `./dolos purge` lists files older than
   `retention_days`, `./dolos purge --yes` deletes them. At the end of a client engagement:
   `./dolos purge --older-than 0 --yes`.

## If something breaks

| Situation | Action |
|---|---|
| A host misbehaves during a run | `./dolos stop`. Note the time; the audit log shows which action ran against which host at that moment (`ts`, `targets`, `argv`). Inform the system owner and the authorizer. Add the host to `exclude` before the next run. |
| The SOC sees an alert from another address in the window | Treat it as real. Dolos only sends from its own host (the audit log's `source_ips`). |
| The audit log fails `verify-audit` | Treat it as a security incident on the Dolos host. Keep the file; compare it with the copy in your SIEM. Dolos refuses to start on such a log: move it and its `.head` file elsewhere as evidence, then start with a new log. |
| The Dolos host is suspected compromised | Stop Dolos (`docker compose down`), isolate the host, follow your incident process. `out/` holds a map of the network's weak spots. |
| A security flaw in Dolos itself | Report it as described in [SECURITY.md](../../SECURITY.md). |

## Maintenance

- **Updates.** Dependabot proposes updates to the pinned images, packages and Actions; CI
  tests them. On the Dolos host, `git pull` and `./dolos up` rebuild from the new pins.
- **Host.** Patch the host OS and Docker regularly; restrict who can log in; encrypt the
  disk.
- **Schedule the purge**, e.g. a weekly cron job:
  `cd /opt/dolos/deploy && ./dolos purge --yes`.
