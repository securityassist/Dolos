# Dolos Recon documentation

Dolos Recon (Dolos for short) behaves like an AI-driven attacker doing reconnaissance on your own network. It shows
the routes you can close, and checks whether your SOC sees the rest. This is the full
documentation. The [README](../README.md) on the front page is the short version.

## Getting started

- [Getting started](getting-started.md): the quick start, the demo, the CLI without a lab,
  deploying in your own network, and following and approving a run.
- [After your first run](after-your-first-run.md): read the report, close routes, ask your
  SIEM what it saw, fix the gap and test again.

## Guide

- [How Dolos works](how-it-works.md): why Dolos exists, why it is sovereign, how the AI
  chooses its steps, the architecture, how the read-only boundary is enforced, and its
  maturity and limitations.
- [Local LLM planner](llm-planner.md): the local model, how to choose one, and what we
  measured.
- [Practice lab](practice-lab.md): the practice network and the telemetry pipeline.

## Features

- [Features overview](features/README.md)
- [What a run does](features/scenario.md)
- [Pace: fast to low-and-slow](features/pace.md)
- [The report](features/report.md)
- [Known exploited vulnerabilities](features/known-exploited.md)
- [Where to place a decoy](features/decoys.md)
- [Detections](features/detections.md)
- [Matching a run with your SIEM](features/siem-matching.md)
- [The log marker](features/log-marker.md)
- [Assumed breach](features/assumed-breach.md)
- [The dashboard](features/dashboard.md)

## Production

- [The assessment pack](production/README.md): for a CISO, DPO or auditor.
- [Production safeguards](production/safeguards.md): the safeguards, the supply chain and
  container hardening.
- [Threat model](production/threat-model.md)
- [Data protection](production/data-protection.md)
- [Operations runbook](production/operations-runbook.md)
- [Client engagements](production/client-engagements.md)
- [Control mapping](production/control-mapping.md)
- [Residual risks](production/residual-risks.md)

## Project

- [Changelog](../CHANGELOG.md)
- [Contributing](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)
- [Code of Conduct](../CODE_OF_CONDUCT.md)
- [License](../LICENSE)
