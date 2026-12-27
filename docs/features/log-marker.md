# The log marker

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
- **In assumed-breach mode it also logs on.** With the [assumed-breach](assumed-breach.md) mode
  on, the marker additionally sends one failed logon as a non-existent name over LDAP (to the
  domain controllers you named) and over SMB (to the SMB servers), so you can also check that
  those authentication logs (Windows 4625) arrive. The password is random and no real account is
  touched. Tested against Samba, not yet against Windows.
  Without the mode the marker sends only the web GET and the DNS query, no logon.

Turn it off with `log_marker: false` in `scope.yaml`.

For each technique your SIEM missed, `compare.md` also says what the export's telemetry shows
around its steps (from the same rows as the
[chain](siem-matching.md#measuring-the-chain)): *log rows seen, no alert: check the
rule*, *no log rows seen: check log collection*, or *cannot tell: no telemetry in the export*.
