# The dashboard

While Dolos is up, it serves a local web page ([screenshot](../getting-started.md#quick-start)) with the same controls:
the configuration and who authorized it, a start button with a choice of pace, the run's
steps as they happen (each with its goal, the steps it builds on, the model's own reasoning
and what it expected, or marked as scripted), the scan results with a tick box per host for
the approval, the report, and an emergency-stop button that is always in view while a run is
active. CLI and dashboard work
on the same run and can be mixed; closing the dashboard does not stop a run.

Once a run has ended, its report is at the top of the page. Red is the intruder and what it found
open, blue is your defence. A bar with the logo takes you to each part:

- **Network:** a map of what sits where. Each segment is a line with its live hosts under it,
  grouped by what they most likely are (a guess from ports, maker and answers), with their open
  ports. A red label is where a route starts, a blue one is a proposed decoy. Addresses that a
  result only named (a page title, a share name, a certificate, SNMP, a DNS zone) are drawn in
  outline: that is where an intruder would look next. Click a host for what Dolos did there.
- **What showed up in the logs, and when:** every step on a UTC time line, sorted by how many rows
  it left in Dolos's own sensor. Red steps found an open route. It shows which steps a SOC
  sees easily and which it has to look for.
- **Seen or missed:** a row per technique. On the left what the intruder did, on the right whether
  it was on the network and whether your SIEM saw it. Open a row for the exact commands and times.
  Until you run `./dolos compare`, it says *SIEM not checked*, with the steps to fill it in and a
  button that copies the Sentinel query. After it, what was missed comes first, with what to do.
- **Routes:** what is open, on which host, and how to close it. Most impact first.
- **Fix:** the work list for IT, most serious first.
- **Decoys:** at most three places for a decoy, and what to alert on.
- **About:** the scope, who drove the run, and what went wrong in it. The whole `report.md` is under it
  as text, with the evidence and references per route and the hunt table per step.

The page is light. **Dark** in the bar switches it, and your browser remembers the choice.

Everything is built from the audit log and the sensor's telemetry of that run. If the sensor
recorded nothing, the page says so, because it then cannot tell what was visible.

**Download report** saves the report as one HTML file, the same as `out/report.html`. It opens in
any browser without Dolos and loads nothing from elsewhere, so you can hand it over or print it
(to paper or PDF, always light, without the text report). It holds addresses, account names and
weaknesses of your network: share it as you would `report.md`.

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
