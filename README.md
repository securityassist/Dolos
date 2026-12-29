<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dolos-banner-dark.png">
  <img src="assets/dolos-banner.png" alt="Dolos. Attack like red, defend like blue, think purple. AI-driven adversary emulation." width="820">
</picture>

# Dolos Recon

**See the paths an AI attacker would take through your network, close the routes it flags, and reveal where your detection has to catch up. Read-only recon, fully local.**

[![CI](https://github.com/securityassist/Dolos-Recon/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/securityassist/Dolos-Recon/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-11283B?logo=python&logoColor=white)](pyproject.toml)
[![License](https://img.shields.io/badge/License-Apache--2.0-11283B)](LICENSE)
[![Read-only](https://img.shields.io/badge/Read--only-by%20design-2E7D32)](docs/how-it-works.md#how-the-boundary-is-enforced)
[![Sovereign](https://img.shields.io/badge/100%25%20local-sovereign-2E7D32)](docs/how-it-works.md#sovereign-by-design)
[![Detections](https://img.shields.io/badge/Detections-KQL%20%7C%20Sigma-0078D4)](docs/features/detections.md)
[![SIEM](https://img.shields.io/badge/SIEM-Sentinel%20%7C%20Splunk%20%7C%20Elastic-0078D4)](docs/features/siem-matching.md)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C62828)](src/pta/cage/actions.py)

Built by **[Security Assist](https://securityassist.nl/)** ·
[Purple Teaming](https://securityassist.nl/diensten/purple-teaming/) ·
[Contact](https://securityassist.nl/contact/)

</div>

---

> **Read-only by design.** Dolos Recon (Dolos for short) discovers, scans and enumerates. It never exploits, never
> uses credentials, never moves laterally and never changes anything on a target. That boundary
> is enforced in code, not just promised here: see
> [How the boundary is enforced](docs/how-it-works.md#how-the-boundary-is-enforced).

Dolos behaves like an **AI-driven attacker** doing reconnaissance on **your own network**, and
turns what it finds into two things you can act on.

**First, it hardens.** Dolos maps the services and lateral paths an attacker would use to reach
your next host, so you can close the routes that should not be open and shrink your attack
surface. A path you remove is one you never have to detect.

**Then, it validates detection.** For the paths you cannot close, Dolos generates real telemetry
in your logs and ships the detections that should fire on it: KQL rules for Microsoft Sentinel,
and Sigma versions for other SIEMs. Where a detection does not fire, you have found a blind spot
before a real attacker does.

Harden what you can, detect the rest.

<p align="center"><img src="assets/network-map.png" alt="The network map from a Dolos Recon report: twelve hosts on the first segment and one behind a firewall, with their open ports, in red what the intruder found open, in blue where to place a decoy" width="820"><br><sub>The network map from the report of a run in the practice lab: red is what the intruder found open, blue is where to place a decoy.</sub></p>

Built for production use under GDPR, NIS2, ISO 27001 and BIO: see the
[control mapping](docs/production/control-mapping.md) for which requirements Dolos supports,
how, and what remains your organization's responsibility.

## Why

SOC teams have almost no real examples of AI-driven attacks to test their detections against.
Classic adversary-simulation tools fire fixed, recognizable test sequences. An AI agent behaves
differently: bursty, improvising, at machine speed with pauses while it "thinks". Dolos
produces that behaviour safely and repeatably, and gives you the detections with it.

**Sovereign by design.** Dolos runs entirely on your own machine. The AI is an open-weights
model served by Ollama on that machine. No prompt, scan result or log line is sent to an AI
provider. Read more in [How Dolos works](docs/how-it-works.md#sovereign-by-design).

## Quick start

Run Dolos on a Linux host **inside the network you want to test**. You need
[Docker](https://docs.docker.com/get-docker/) with the Compose v2 plugin. Nothing else is
installed on the host, and nothing leaves it.

```bash
git clone https://github.com/securityassist/Dolos-Recon.git
cd Dolos-Recon/deploy
./dolos up        # build and start Dolos
./dolos init      # wizard: scope, exclusions, and who authorized the test
./dolos start     # run in the background   (./dolos status to follow, ./dolos stop to abort)
./dolos approve   # continue past the scan results   (./dolos report for the result)
```

Prefer a browser? `./dolos dashboard` gives you the same controls in a local web page, with
every step the AI takes and why:

<p align="center"><img src="assets/demo.gif" alt="The Dolos Recon dashboard during a run: the configuration, steps arriving with the model's reasons, two steps refused by the cage, then the report with the network map, the timeline, what the SOC should have seen, the routes to close, the fix list and the decoys" width="820"><br><sub>A real run of the local model in the practice lab: an hour, played back in 38 seconds.</sub></p>

No network to point it at yet? `make demo` runs the whole loop against a throwaway practice
network. See [Getting started](docs/getting-started.md) for the demo, the CLI and the full
deployment guide.

## What you get

- **An AI that chooses every step.** A local model decides what to look at next, based on what
  the previous steps found. See [What a run does](docs/features/scenario.md).
- **A hard read-only boundary.** A closed set of 35 actions, checked for scope and logged in a
  hash-chained audit log. Dolos uses no credentials, with one opt-in exception below. See
  [How the boundary is enforced](docs/how-it-works.md#how-the-boundary-is-enforced).
- **Routes to close.** The report shows the lateral paths an attacker would use, and which to
  close first. See [The report](docs/features/report.md).
- **Detections that should fire.** KQL rules for Microsoft Sentinel and Sigma for other SIEMs.
  See [Detections](docs/features/detections.md).
- **A check against your own SIEM.** Compare what your SOC saw with what Dolos did. See
  [Matching a run with your SIEM](docs/features/siem-matching.md).
- **A log marker.** One harmless string at the end of a run shows which logs arrive. See
  [The log marker](docs/features/log-marker.md).
- **The three best places for a decoy.** See [Where to place a decoy](docs/features/decoys.md).
- **An optional assumed-breach mode.** Off by default. Given one ordinary account you supply, it
  reads Active Directory the way an intruder would after phishing a user, to test the detections
  that only fire on a logged-on read. Read-only; Dolos never guesses or sprays a password. See
  [Assumed breach](docs/features/assumed-breach.md).

All features are listed in the [features overview](docs/features/README.md).

## Measured results

Measured on a practice network that the agent was never tuned on: a small company with a second
segment behind a firewall, and services that our other labs do not have. Three runs each, at most
40 steps per run:

| Hardware | Planner | Found of what the lab holds | Hidden services behind the firewall | Time per run |
|---|---|---|---|---|
| 4 CPU cores, 16 GB memory, no GPU | Fixed rules (no AI) | 40%, 42%, 60% | 0, 0, 0 of 6 | 4 minutes |
| 4 CPU cores, 16 GB memory, no GPU | `qwen3.5:9b` | 75%, 70%, 67% | 5, 4, 2 of 6 | 68 to 105 minutes |

Dolos ran in a virtual machine of that size. The model follows clues that fixed rules have no rule for, but it is slow on this
hardware, missed the UDP service in every run, and in the third run the fixed rules took over for the
last steps. We built this lab ourselves, so expect other numbers on your own network. All figures,
the weak ones included, are in [Practice lab](docs/practice-lab.md#the-results-on-the-unseen-lab).
Larger models on a GPU are next.

## Documentation

| Section | What is in it |
|---|---|
| [Getting started](docs/getting-started.md) | Quick start, the demo, the CLI, deploying in your own network |
| [After your first run](docs/after-your-first-run.md) | From the report to a fixed gap and a second run |
| [How Dolos works](docs/how-it-works.md) | Why, the architecture, the boundary, maturity and limitations |
| [Features](docs/features/README.md) | Every feature, one page each |
| [Local LLM planner](docs/llm-planner.md) | The local model, choosing one, measured results |
| [Practice lab](docs/practice-lab.md) | The practice network and the telemetry pipeline |
| [Production](docs/production/README.md) | Safeguards, threat model, GDPR, runbook, control mapping |

The full index is in [docs/README.md](docs/README.md).

## License

Copyright 2026 [Security Assist](https://securityassist.nl/). Licensed under
[Apache-2.0](LICENSE); see [NOTICE](NOTICE). Security problems: see [SECURITY.md](SECURITY.md).
Changes per release: [CHANGELOG.md](CHANGELOG.md). Contributions are welcome: see
[CONTRIBUTING.md](CONTRIBUTING.md) (commits are signed off under the DCO) and the
[Code of Conduct](CODE_OF_CONDUCT.md). To cite Dolos, use [CITATION.cff](CITATION.cff).

---

<div align="center">

### Developed by Security Assist

<a href="https://securityassist.nl/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/security-assist-logo-white.png">
    <img src="assets/security-assist-logo.png" alt="Security Assist logo" width="120">
  </picture>
</a>

**Security Assist B.V.** · Amsterdam

[![Website](https://img.shields.io/badge/securityassist.nl-11283B?style=for-the-badge)](https://securityassist.nl/)
[![Purple Teaming](https://img.shields.io/badge/Purple%20Teaming-6A1B9A?style=for-the-badge)](https://securityassist.nl/diensten/purple-teaming/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/arnoud-smit-162279b2)
[![Medium](https://img.shields.io/badge/Medium-000000?style=for-the-badge&logo=medium&logoColor=white)](https://medium.com/@a.smit_47799)

[Services](https://securityassist.nl/diensten/) · [Knowledge base](https://securityassist.nl/kennisbank/) · [Contact](https://securityassist.nl/contact/)

</div>
