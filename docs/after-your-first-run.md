# After your first run

A run has ended. This page takes you from the report to a fixed gap and a second run that
proves the fix. Every step links to the page with the details. The commands run in `deploy/`.

## 1. Read the report

Open the report: `./dolos report` prints `out/report.md`, and the dashboard shows it as its
first card. To hand it over or print it, use `out/report.html`: the same view in one file. Read
it in this order.

- **The summary** says what the run found and what to do first.
- **Part 1: what an intruder learns.** The hosts and services, the network segments, the known
  exploited vulnerabilities, and the routes to close, most impact first.
- **Part 2: would your SOC have seen it.** Which techniques the run executed, what Dolos's own
  sensor recorded, and which shipped rules fired on it. This is Dolos's own view. Your SIEM is
  step 3.

Details: [The report](features/report.md).

## 2. Close what you can

Start with the routes in *Close these routes*. Each comes with a concrete action per host, such
as turning on SMB signing or removing an anonymous share. A route you close is one you never
have to detect. Fix a known exploited vulnerability first if the report names one.

Details: [Close these routes](features/report.md#close-these-routes) and
[Known exploited vulnerabilities](features/known-exploited.md).

## 3. Ask your SIEM what it saw

1. Take the query for your SIEM from `out/`: `sentinel_query.kql`, `splunk_query.spl` or
   `elastic_query.esql`. It finds every alert in the run's time window that names the Dolos
   host. The Sentinel query also returns the telemetry and the [log marker](features/log-marker.md).
2. Run it in your SIEM and export the result as CSV or JSON.
3. Run `./dolos compare export.csv`. It writes `out/compare.md` and `out/compare.json`.

Details: [Matching a run with your SIEM](features/siem-matching.md).

## 4. Read the comparison

`compare.md` marks each technique the run executed as **detected** or **missed**. For each
missed technique it says where the gap is:

| `compare.md` says | What it means | What to do |
|---|---|---|
| *log rows seen, no alert: check the rule* | The logs arrive, but no rule raised an alert | Go to step 5, rules |
| *no log rows seen: check log collection* | Nothing from the Dolos host arrived around the step | Go to step 5, logs |
| *cannot tell: no telemetry in the export* | The export has alerts only | Use the Sentinel query, or give Elastic's second export too |

The section *Log marker* lists the tables that received the marker. Each one shows that its
log source reaches your SIEM. It says nothing about other sources, and a missing table is a
hint, not proof.

## 5. Fix the gap

- **Logs.** Check that the source logs the activity, that it is forwarded, and that it lands in
  the table you expect. The marker search (`out/marker_search.kql`) shows quickly which web
  and DNS logs arrive.
- **Rules.** `compare.md` names the shipped Dolos rule to import for the technique. Import it
  from `detections/` as a scheduled analytics rule, run its query in Logs first, and tune its
  threshold to your network. For another SIEM, use the Sigma version in `detections/sigma/`.
- **No source can see it.** Then `compare.md` names a decoy. The report's top 3 says where a
  decoy pays off most.

Never write a rule or exclusion that matches the log marker: an attacker could hide behind it.

Details: [Detections](features/detections.md), [In your own
Sentinel](features/detections.md#in-your-own-sentinel) and [Where to place a
decoy](features/decoys.md).

## 6. Test again

Run again with the same seed, so the second run behaves as much like the first as it can:

```bash
./dolos status                 # shows the seed of the last run
./dolos start --seed <seed>
```

Then repeat steps 3 and 4 and check that the technique now shows as detected. On a real
network the second run will not be identical: hosts answer differently, so the model may choose
other steps. The seed keeps the pace and the parameters the same.

To test a slow intruder as well, run once more with `--pace slow` or `--pace crawl`. The report
says at what pace each rule goes blind: [Pace](features/pace.md).
