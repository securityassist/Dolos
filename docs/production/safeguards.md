# Production safeguards

A config written by `dolos init` says `environment: production` unless you chose a test
network, and production is also the default for a config that names no environment. The
practice lab's configs say `environment: lab`. In production the cage enforces, on every single
step:

| Safeguard | What happens |
|---|---|
| **Authorization period** | `authorization.reference` and `valid_until` are required, and the period may be at most 366 days. Before `date` or after `valid_until` the cage refuses every action, and `dolos start` will not start. |
| **Scan window** | `window:` (days, start, end, time zone) is required. Outside it every action is refused, and a run that is still going when the window closes stops at the next step. Office hours are the default, so the SOC is there to notice the run. |
| **Timing ceiling** | nmap runs no faster than `-T3`, nmap's own default. A planner that asks for more gets `-T3`, and the audit log records the change (`capped`). |
| **Pace** | At `slow` and `crawl` nmap runs no faster than `-T2`; at `crawl` every probe waits 120 seconds and a scan covers at most 100 ports. The cage sets these on every scan, whatever the planner asks, and records them (`capped`). No action runs past the end of the scan window or the run. See [Pace](../features/pace.md). |
| **Fragile devices** (every environment) | As soon as a scan shows a printer port (9100, 515, 631) or an industrial or building control port (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, BACnet 47808, IEC 104 2404, OPC UA 4840, Niagara Fox 1911) open on a host, the cage excludes that host for the rest of the run. Raw print ports print what they receive, and old controllers can hang on a probe. The host stays in the results, with a `fragile_host` record in the audit log. Most of these ports are not in nmap's top ports, so every TCP port scan also checks the ones it would not cover, with the same targets, timing and delay. A scan stopped at its time limit still counts for the hosts it finished. A UDP scan is refused until a port scan of that host has finished, so a printer never gets one. |
| **Retention** | `retention_days` (default 90). The audit log, results, reports and sensor logs contain host names and account names, which can be personal data. `./dolos purge` lists what is older than that; `./dolos purge --yes` deletes it. |

**`environment: test`** is for a test network: the authorization period holds just as in
production, the fragile-device rule, pace and retention too, but there is no scan window (runs
may act at any hour) and the timing ceiling is `-T4`. A `window:` written by hand is still
enforced. Choose it only when the authorizer agrees that nobody needs to watch the run as it
happens.

Every run records the policy it ran under (`environment`, pace, timing ceiling, period, window) in
its `run_start` audit record, next to the authorization.

## Supply chain and container hardening

You build the images yourself, from this repository; nothing is pulled from a Dolos registry.
What goes into them is pinned, and tests keep it that way
([`tests/test_supply_chain.py`](../../tests/test_supply_chain.py)):

- **Base and service images by digest.** The Python base image, Zeek, Ollama and the Kusto
  emulator are pinned by `sha256` digest, so a rebuild gets exactly the same image.
- **Python packages by hash.** The image installs its dependencies from
  [`requirements.lock`](../../requirements.lock) with `pip --require-hashes`, then Dolos itself
  without any further downloads. httpx is a pinned release binary, checked against its
  SHA-256. ffuf and kerbrute are built from source in the image, because their published
  binaries carry known vulnerable code; every Go module is verified against the public Go
  checksum database.
- **GitHub Actions by commit SHA**, not by a tag that can be moved.
- **Checked on every push:** `pip-audit` on the lockfile, a CycloneDX SBOM of the image (kept
  as a CI artifact), and an image scan that fails on any critical vulnerability with a fix
  available. Dependabot proposes updates to every pin as a pull request, and CI tests each one.

The container that runs in your network is unprivileged:

| Container | Runs as | Capabilities | Root filesystem | Network |
|---|---|---|---|---|
| `dolos` | the owner of the `deploy/` folder (never root) | none, except `CAP_NET_RAW` on the nmap binary alone, for the ping sweep and the UDP scan | read-only | host network: scans leave from this host, as a real agent on it would |
| `zeek` (Dolos's own sensor) | the owner of the `deploy/` folder (never root) | `NET_RAW` and `NET_ADMIN` on the zeek binary alone, for packet capture; all others dropped | read-only | host network, listen only |
| `ollama`, and `kusto` if you start it | the vendor image's default | Docker's defaults | writable | published on `127.0.0.1` only |

### Prebuilt and signed (optional)

Each release also publishes the same image to GitHub's container registry
(`ghcr.io/securityassist/dolos:<version>`), signed with cosign and with build provenance
attested by GitHub Actions; the release lists its digest and attaches its SBOM. To use it:

```bash
DOLOS_IMAGE=ghcr ./dolos up     # keep DOLOS_IMAGE=ghcr set for later ./dolos up calls
```

`./dolos` looks up the image for this checkout's version, pins it by digest, and verifies it
before it starts anything: with `cosign verify` (the signature must come from this
repository's release workflow at that version's tag), or else with `gh attestation verify` (GitHub CLI 2.49 or later).
Without either tool, or if verification fails, it refuses and says so. Dolos's own sensor is
still built locally.

Building locally stays the default: you run what you can read, and nothing is pulled from a
registry unless you choose to. Pulling the image is an internet step, like downloading the
model.

Upgrading from a version that ran as root: `./dolos` tells you once to hand `out/` and
`config/` back to their owner (`sudo chown -R ...`). The practice lab still runs its
attacker as root, so it can write next to its root-run sensors; that only affects the lab.
