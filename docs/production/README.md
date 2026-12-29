# Dolos Recon in production: the assessment pack

This folder is for the people who decide whether Dolos may run in a production network: the
CISO, the data protection officer, the auditor and the team that will operate it. It covers
running Dolos in your own network and running it at a client of Security Assist.

| Document | For | Answers |
|---|---|---|
| [Production safeguards](safeguards.md) | CISO, operators | The safeguards in the product, the supply chain and container hardening |
| [Threat model](threat-model.md) | CISO, security architect | What could go wrong with Dolos itself, and what stops it |
| [Data protection](data-protection.md) | DPO, privacy officer | Which personal data a run touches, where it stays, for how long, and the DPIA screening |
| [Operations runbook](operations-runbook.md) | Operators, SOC | Before, during and after a run; the emergency stop; what to do if something breaks |
| [Client engagements](client-engagements.md) | Security Assist and its clients | What is agreed in writing before Dolos runs in a client's network |
| [Control mapping](control-mapping.md) | Auditor, compliance | NIS2, ISO/IEC 27001:2022, BIO and GDPR requirements, and the evidence in this repository |
| [Residual risks](residual-risks.md) | CISO, risk owner | What remains after the controls, and who accepts it |

## What Dolos is, in one paragraph

Dolos simulates the reconnaissance an AI-driven intruder does after getting into a network:
it finds hosts, services, domain controllers, shares, accounts and web applications, using
only read-only actions and never a password. It then checks which of those steps your
detections saw. A local language model plans the run (a fixed script takes over if the
model gets stuck); either way it can only propose steps from a closed list, and a separate execution layer (the *cage*)
decides whether a step runs. Everything runs on one Linux host inside your network. Nothing
is sent outside it.

## The claims, and where each is enforced

Each claim below is enforced in code and covered by tests, unless the last column says it is
a procedure.

| Claim | Enforced by | Test |
|---|---|---|
| Only read-only actions from a closed list can run | [`src/pta/cage/actions.py`](../../src/pta/cage/actions.py), [`executor.py`](../../src/pta/cage/executor.py) | `tests/test_cage.py`, `tests/test_arsenal.py` |
| No password is ever tried; no exploitation, no file is read from a share | The list itself: no such action exists | `tests/test_arsenal.py` |
| Only private addresses inside the configured scope, exclusions honoured | [`src/pta/cage/scope.py`](../../src/pta/cage/scope.py) | `tests/test_cage.py`, `tests/test_exclusions.py` |
| Only within the authorization period and the scan window (production) | [`src/pta/cage/policy.py`](../../src/pta/cage/policy.py) | `tests/test_policy.py` |
| nmap no faster than `-T3` (production) | `policy.py`, `executor.py` | `tests/test_policy.py` |
| The pace (timing, delay between probes, port cap) is set by the cage on every scan; no action runs past the scan window or the run | `policy.py`, `executor.py` | `tests/test_pace.py` |
| Printers and industrial controllers get nothing after the scan that found them | `policy.py` | `tests/test_policy.py` |
| Every proposal, allowed or refused, is logged in a hash chain | [`src/pta/cage/audit.py`](../../src/pta/cage/audit.py) | `tests/test_cage.py` (`pta verify-audit`) |
| An operator can stop a run at once | [`src/pta/control.py`](../../src/pta/control.py) | `tests/test_control.py`, `tests/test_phases.py` |
| The AI model is local; cloud models are refused | [`src/pta/planner/llm.py`](../../src/pta/planner/llm.py), [`config.py`](../../src/pta/config.py) | `tests/test_llm_planner.py`, `tests/test_models.py` |
| The container runs unprivileged; images and packages are pinned | [`deploy/docker-compose.yml`](../../deploy/docker-compose.yml), [`lab/attacker/Dockerfile`](../../lab/attacker/Dockerfile) | `tests/test_supply_chain.py` |
| Run output is deleted after the retention period | [`src/pta/retention.py`](../../src/pta/retention.py) | `tests/test_policy.py`; running `dolos purge` on schedule is a **procedure** |
| Someone authorized the run | Config validation requires name, reference and period | `tests/test_policy.py`; that the person really is authorized is a **procedure** |

## What this pack cannot give you

- **An independent assessment.** Everything here is written by the maintainer. A code review
  or penetration test by a third party is the step that turns these claims into assurance.
- **A guarantee that read-only is harmless.** Read-only reconnaissance is far less risky
  than exploitation, but scanning can still upset fragile systems and trigger alerts. The
  safeguards reduce that; the [residual risks](residual-risks.md) say what is left.
- **Legal advice.** The data protection and engagement documents describe what Dolos does
  and what is usually agreed. Your own legal or privacy counsel decides what your
  organization needs.
