# The dashboard

While Dolos is up, it serves a local web page ([screenshot](../getting-started.md#quick-start)) with the same controls:
the configuration and who authorized it, a start button with a choice of pace, the run's
steps as they happen (each with its goal, the steps it builds on, the model's own reasoning
and what it expected, or marked as scripted), the scan results with a tick box per host for
the approval, the report with who drove the run and its summary, the **full report**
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

**Download report** saves the report card as one HTML file, the same as `out/report.html`. It
opens in any browser without Dolos and loads nothing from elsewhere, so you can hand it over or
print it (to paper or PDF, on a light page, without the query and the full text report). It holds
addresses, account names and weaknesses of your network: share it as you would `report.md`.

A bar under the logo takes you to each part (**Overview**, **Network**, **SOC**, **Fix**, **Run**). It
stays in view, lights up where you are, and counts what your SOC missed (or what is not checked
yet) and the routes to close. The report card is laid out for the people who act on it:

- **Summary:** tiles (live hosts, routes to close, known exploited vulnerabilities, whether your
  SIEM saw the run, decoy places, where the run's time went) and two short lists of
  next steps, one for the SOC and one for IT.
- **Part 1, what an intruder learns:** a **network map** of what sits where: each segment as a
  line, Dolos's own position, what was never touched, and every live host grouped by what it
  most likely is (from its ports and maker: a guess, and the page says so), with its open ports
  coloured by risk and the proposed decoys drawn dashed. Below it the **attacker's route**, step
  by step, then the attack graph.
- **Part 2, would your SOC have seen it:** the result on top, then a row per technique the run
  executed: what Dolos did in plain words, whether it was on the network, whether your SOC saw it,
  and what to do. Missed ones come first. Open a row for the time, the command and the target.
  Before `compare` it is a checklist, with a button that copies the run's Sentinel query.
  A **timeline** in UTC shows each tool's start and end, coloured by tactic, with the
  agent's thinking time between steps. The **SOC hunt** table gives per step the time, the
  exact command (with a copy button), the target, the technique and what Dolos's sensor logged,
  filterable by tactic or text, with the run's Sentinel query underneath.
- **Part 3, what to do:** the routes to close, the decoy places, a fix list for
  IT (most serious first) and the run's quality (time-outs, refused steps, where the agent kept returning).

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
