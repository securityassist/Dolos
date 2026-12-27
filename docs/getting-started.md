# Getting started


## Quick start

The real use of Dolos: run it on a host **inside the network you want to test**, let the AI
work through that network, and see which of your detections fire.

**What you need:** one Linux host with [Docker](https://docs.docker.com/get-docker/) and the
Compose v2 plugin (the `docker compose` command, not the old `docker-compose`), reachable to the
subnet you are testing. Docker runs the moving parts as containers (Dolos itself, its own
network sensor, and the local Kusto (KQL) engine), so nothing else is installed on the host, and
nothing leaves it.

```bash
git clone https://github.com/securityassist/Dolos.git
cd Dolos/deploy
./dolos up        # build and start Dolos and the local Kusto engine
./dolos init      # wizard: scope, exclusions, and who authorized the test
./dolos start     # run in the background   (./dolos status to follow, ./dolos stop to abort)
./dolos approve   # continue past the scan results   (./dolos report for the detections)
```

Prefer a browser? `./dolos dashboard` gives you the same controls in a local web page, with
every step the AI takes and why:

<p align="center"><img src="../assets/demo.gif" alt="The Dolos dashboard during a run: the configuration, the Start button, steps arriving with their reasons, the scan results waiting for approval, then the summary, the routes to close, the detection gaps and the full report" width="820"><br><sub>A scripted run in the practice lab, sped up.</sub></p>

`./dolos up` builds the image from this checkout. To use the signed release image instead,
see [Prebuilt and signed (optional)](production/safeguards.md#prebuilt-and-signed-optional).

The wizard proposes your own subnet as the scope and excludes the host for you, and in a
production network the gateway too; the run scans, shows what it found, waits for your `approve`, then runs its follow-ups. The full
reference (the approval flow, skipping hosts, and the web dashboard) is in
[Deploy in your own network](#deploy-in-your-own-network).

### Try it first: the demo

No network to point it at yet? `make demo` runs the **whole loop against a throwaway practice
network** in one command, so you can see what Dolos does before deploying it for real. It needs
only Docker (about 8 GB free disk, 4 GB RAM); no real network, no Azure tenant, no cloud AI.

```bash
git clone https://github.com/securityassist/Dolos.git && cd Dolos
make demo            # no make installed? run exactly: bash lab/demo.sh
```

It builds the containers (first run only, a few minutes), starts a fresh practice network, lets
the local model work through it inside the cage, normalizes the logs to Microsoft Sentinel's
ASIM schema, loads them into the local Kusto emulator, runs every detection, and writes
`out/report.md`. Download the model once first (`make lab-llm-pull`, 3.3 GB, the only step that
uses the internet). On a CPU without a GPU a run takes about half an hour;
`PLANNER=scripted make demo` runs the fixed test scenario without a model in about four
minutes, as CI does.

```text
[5/5] Running every detection against the telemetry
  FIRES   ad_srv_record_enumeration       1 rows  Dolos - DNS SRV record enumeration of an Active Directory domain
  FIRES   ai_agent_recon_burst            1 rows  Dolos - AI-agent recon burst (several recon techniques from one source)
  FIRES   host_discovery_sweep            1 rows  Dolos - ICMP host discovery sweep
  ...
coverage of executed techniques:
  T1018       DETECTED      by ad_srv_record_enumeration, ai_agent_recon_burst, host_discovery_sweep  (executed by dns_srv_lookup, ping_sweep)
  ...
```

`SEED=7 make demo` takes another path through the network, `SPEED=4` shortens the agent's
pauses, `KEEP=0` stops the lab afterwards.

```bash
make lab-llm-pull    # once: download the local model (3.3 GB); the only step that uses the internet
make demo
```

### Just the CLI, no lab

To inspect the cage itself without starting a network, install the `pta` CLI and run actions in
dry-run (they are validated and audited, but nothing is sent):

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                          # includes the cage-bypass test suite
pta actions                                     # the fixed registry and its fingerprint
pta exec config/scope.example.yaml port_scan '{"target": "10.66.2.10", "top_ports": 20}' --dry-run
pta exec config/scope.example.yaml port_scan '{"target": "8.8.8.8"}' --dry-run   # DENIED: scope
```

## Deploy in your own network

One Linux host with Docker, inside the network you want to test. Dolos scans from that host,
runs its own network sensor (Zeek) on it, and evaluates the detections in a local Kusto
emulator. That sensor is only Dolos's own check; the detections themselves run on the logs
you already collect in Sentinel.
Nothing leaves the host.

> **Assessing Dolos for production?** [`docs/production/`](production/README.md) has
> the threat model, the data protection description (GDPR), the operations runbook, the
> checklist for client engagements, the mapping to NIS2, ISO/IEC 27001, BIO and GDPR, and the
> residual risks.

```bash
git clone https://github.com/securityassist/Dolos.git && cd Dolos/deploy
./dolos up        # build and start Dolos and the local Kusto emulator
./dolos init      # the wizard: scope, exclusions, which model, pace, authorization
./dolos start     # start a run in the background (--pace slow for a patient intruder)
./dolos status    # phase, steps, scan results
./dolos approve   # continue after the scan results (--skip-host IP to leave hosts out)
./dolos stop      # emergency stop, at any moment
./dolos report    # the detection report of the last run
./dolos siem      # the query that finds this run's alerts in your SIEM
./dolos compare export.csv   # what your SOC saw of what the AI did, and how fast
./dolos dashboard # the same in a local web page: shows its link
```

**`./dolos init`** looks at the host's interfaces and proposes the subnet of the default route
as the scope (narrowed to a /24 if the subnet is wider than /16). It first asks whether the
network is production or test. The host's own address is always excluded. In production the
default gateway is excluded too: everyone's traffic depends on it, it often belongs to another
team, and a router that blocks scanners could cut Dolos off mid-run. In a test network it stays
in scope, as it is one of an intruder's first targets (its admin page, DNS, UPnP). You add
anything else that must never be touched, such as critical servers. It asks which model drives the run, the [pace](features/pace.md),
whether to wait for your approval after the scan, the maximum run time, the interface for the
network sensor, and an explicit confirmation that you are authorized to test
the scope: your name, the engagement letter or change ticket, and the last day the authorization
covers. Then it asks whether this is a production or a test network: production asks for the
scan window (office hours by default), test has none, so runs may act at any hour (see
[Production safeguards](production/safeguards.md)). The result is `config/scope.yaml`, validated before it is
written; edit it by hand or run the wizard again. Flags make it scriptable:
`./dolos init --yes --authorized-by "Jane Doe" --reference CHG-1234 --valid-until 2027-03-31
--window "mon-fri 09:00-17:00" --scope 192.168.10.0/24 --exclude 192.168.10.5`; for a test
network, `--environment test` without `--window`.

### Big networks

One run can cover more than a /24. Three things decide how far it gets.

- **Time.** On a CPU, the model thinks for minutes per step: in a run on a home network, 83%
  of the hour went to thinking and 17% to the tools. Plan for about an hour per /24.
  `max_duration_s` may be up to 12 hours at any pace, and `./dolos init` proposes an hour per
  256 addresses in scope.
  In production, the scan window still ends a run, however long `max_duration_s` is. A GPU
  takes the thinking down to seconds per step.
- **Steps.** The model gets `llm.max_steps` steps (default 30). That fits about 30 live hosts.
  Beyond that, the budget grows by `llm.extra_steps_per_10_hosts` steps (default 2) per 10 live
  hosts found, up to `llm.step_cap` (default 120). If the budget runs out before every host is
  port-scanned, the script scans the rest, and the report says so.
- **Context.** Beyond 30 live hosts, the prompt lists hosts with nothing to show by address
  only. Raise `llm.num_ctx` if the audit log shows `context_trimmed`.

What fits, on 4 CPU cores with the default model:

| Live hosts | Steps | Run time |
|---|---|---|
| up to 30 (one office /24) | 30 | about an hour |
| 100 | 44 | about 2 hours |
| 300 to 480 | 84 to 120 | 3.5 to 5 hours |

These times are estimates from about 2.5 minutes per step. We measured a /24; we have not yet
measured a bigger network. For a big network, one run per segment is often the better choice:
each gets its own report and its own `compare`, and an intruder also works one segment at a
time.

### Following and approving a run

`./dolos status` shows the steps, the scan results and whether the run waits for your approval
([the order of a run](features/scenario.md#the-subnet_recon-scenario)):

```text
$ ./dolos status
status:   awaiting_approval
phase:    results
scope:    10.66.2.8/29   excluding 10.66.2.12
  [   1.5s]  1. ping_sweep       map live hosts in 10.66.2.8/29, skipping 10.66.2.12
  [   1.9s]  2. port_scan        10.66.2.11 answered the sweep: scan its top 500 TCP ports
  ...
scan results: 2 live host(s)
  10.66.2.10
         80  http nginx 1.27.5
  10.66.2.11
         22  ssh OpenSSH 9.7
planned follow-ups: 2
  10.66.2.10      http_probe       web server on 10.66.2.10:80: look at the front page and a few usual paths
  10.66.2.11      nse_safe         SSH on 10.66.2.11: collect its host keys

WAITING FOR APPROVAL since 14:05 UTC; the run's own time stands still meanwhile.
  Continue with:    dolos approve
```

**`./dolos stop`** sends the run a stop signal: the tool that is running (nmap, curl,
smbclient) is killed at once with its whole process group, and the audit log records the
interrupted action and `run_end stopped=operator`.

> **Safety notes.** Dolos only ever does the read-only actions in its registry, inside the scope, minus
> the exclusions; the cage refuses everything else and logs it. Still, scans can trip alarms
> and fragile devices: tell your SOC, and exclude what you would not scan by hand. Dolos runs
> on the host's network here, so the lab's network isolation of Kusto no longer applies:
> Kusto listens on `127.0.0.1` only; the cage refuses loopback, and the wizard excludes the
> host's own address (keep it in `exclude:` if you edit the config by hand).
> Files in `deploy/out/` and `deploy/config/` belong to the owner of the `deploy/` folder, the
> account the container runs as.
> `./dolos up` accepts Microsoft's EULA for the Kusto emulator, as in the lab.

To try this without a real network, the practice lab can stand in for one: with the lab
running (`make lab-up`), give the wizard `--scope 10.66.2.8/29 --interface pta-lab0`. If the
lab's Kusto already holds port 8080, start the field one on another port:
`KUSTO_PORT=8081 ./dolos up` (and keep `KUSTO_PORT` set for the other commands).

## Keeping Dolos up to date

The Dolos code lives in the image that `./dolos up` builds from your checkout. Your
configuration (`deploy/config/`) and your run output (`deploy/out/`) sit next to it and are
never part of the image, so an update keeps them.

To move to a newer version:

```bash
cd Dolos/deploy
./dolos update
```

`./dolos update` refuses while a run is active (finish it, or `./dolos stop` it first), then
moves the checkout to the newest release, rebuilds the image, and validates your
`config/scope.yaml` against the new version. It prints the old and new version and commit. What
changed per version is in [CHANGELOG.md](../CHANGELOG.md).

It never moves to unreleased code by itself. `./dolos update --main` does: the latest code from
`main`, built here, without a signed image. If your checkout is already newer than the latest
release, `./dolos update` says so and changes nothing.

By hand it is the same three steps: `git fetch --tags` and `git merge --ff-only vX.Y.Z` in the
checkout, `./dolos up` to rebuild, and `check-config`. The config is strict (`extra=forbid`): if a
version renames or drops a key, `check-config` says so, and the CHANGELOG explains the change.

Only the Python code needs the rebuild; the detection rules in `detections/` are mounted into
the container, so a newer checkout alone updates them. With the signed release image
(`DOLOS_IMAGE=ghcr`), `./dolos update` pulls and verifies that release's image instead of building
locally. Dolos refuses that image when the checkout is not exactly that release: it would be older
than the code next to it. On a host with no internet, build the new image elsewhere and move
it over, or use the signed release image; a local rebuild needs to fetch its base layers.
