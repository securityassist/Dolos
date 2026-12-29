# Contributing to Dolos

Thank you for considering a contribution. Bug reports, detection improvements, documentation
fixes and new read-only actions are all welcome. This page says how to set up, what Dolos will
and will not accept, and how to get a change merged.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Security problems are
not reported as issues: see [SECURITY.md](SECURITY.md).

## The boundary

Dolos is **read-only reconnaissance**, and that is not negotiable. A change that does any of
the following is declined, however useful it may be elsewhere:

- exploiting a service, or anything that changes state on a target;
- trying a password, using credentials, or obtaining a ticket or token;
- opening a file on a share, or reading file contents;
- moving laterally, or running code on a target;
- sending data off the Dolos host (telemetry, prompts, scan results), or calling a cloud AI;
- letting a config file, the planner or a model widen what the cage allows.

If you are unsure whether an idea fits, open a feature request first and ask.

## Setting up

```bash
git clone https://github.com/securityassist/Dolos-Recon.git && cd Dolos-Recon
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                      # the whole suite, including the cage-bypass tests
ruff check src tests
```

Most tests need nothing else. The ones that run KQL need the local Kusto emulator and skip
without it. For the full loop, the practice lab needs Docker with Compose v2:

```bash
make lab-up && make lab-smoke     # start the lab; run each action once and check the sensors
make lab-scenario                 # the scripted scenario, then load and evaluate
make lab-down
```

The demo GIF on the README is recorded from the dashboard during a lab run with
[`lab/record_demo.py`](lab/record_demo.py); its header says what it needs.

## Adding a read-only action

1. Add it to the registry in [`src/pta/cage/actions.py`](src/pta/cage/actions.py): a strict
   pydantic model for its parameters (IP literals, bounded integers, fixed lists; no free
   strings), a builder that returns a fixed argv, its ATT&CK technique and a one-line purpose.
2. Use only a binary in `ALLOWED_BINARIES`. A new binary is a bigger change: it must be pinned
   in the image and justified in the PR.
3. Add tests: the argv it builds (`tests/test_arsenal.py`), and that bad parameters and
   out-of-scope targets are refused (`tests/test_cage.py`).
4. The registry's fingerprint changes; that is expected and shows in the audit log.
5. Add it to `lab/smoke.sh` if the lab has a target for it, and to the action list in
   [docs/how-it-works.md](docs/how-it-works.md#how-the-boundary-is-enforced).

## Adding or changing a detection

- A Sentinel rule is one YAML file in [`detections/`](detections/) if an endpoint-heavy
  Sentinel can feed it, or in [`detections/sensor/`](detections/sensor/) if it needs a network
  sensor or web server log of its own. It reads ASIM parsers, never a table.
- Put its threshold in a `let` at the top of the query (`let MinPorts = 10;`), so it can be
  tuned and the pace analysis can read it.
- Add lab telemetry that makes it fire and a test that checks it does, and stays quiet below
  its threshold.
- Add a Sigma version in `detections/sigma/` (or `detections/sigma/sensor/`) where it
  translates; the tests check both reach the same verdict.

## Documentation style

English, short sentences, concrete examples. No em-dashes. No compliance claims ("NIS2
compliant"); say what Dolos does and let the reader map it. Keep the README and `docs/` in step
with the code: counts, flags, config keys and report sections. The README is the short front
page; details go in `docs/`, and every new page is linked from `docs/README.md`.

## Pull requests

- One topic per PR, with a CHANGELOG line under `Unreleased`.
- `pytest` and `ruff check src tests` pass.
- Say in the PR whether the read-only boundary is touched, and if so, why it still holds.
- Fixtures use lab or documentation addresses (10.66.2.0/24, 192.0.2.0/24), never data from a
  real network.

## Sign your commits (DCO)

Dolos uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/). By
adding a `Signed-off-by` line to a commit you certify that you wrote the change or otherwise
have the right to submit it under the project's license (Apache-2.0).

```bash
git commit -s -m "Explain what the change does"
```

This adds `Signed-off-by: Your Name <you@example.com>`, matching your commit's author email.
A check on every pull request refuses commits without it. Forgot? `git commit --amend -s` for
the last commit, or `git rebase --signoff main` for all of them, then force-push your branch.
