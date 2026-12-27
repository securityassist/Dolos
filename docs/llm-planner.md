# Local LLM planner

A local model drives the whole run (`planner: llm`, the default): it chooses every step, the
sweep included.

**How it runs.** A local model is just a file of weights (3.3 GB for `qwen3.5:4b`, the default).
[Ollama](https://ollama.com) loads that file and serves it over HTTP on your own machine; Dolos
talks to that endpoint, and nothing leaves the host. You download the model
once with `make lab-llm-pull` (or `./dolos llm-pull`), the only step that uses the internet.
After that `PLANNER=llm` starts Ollama for you. The model never runs anything itself. It works
towards goals (map the hosts, identify the services, find the domain, learn what is exposed
without credentials, rank the targets), not a port-to-tool script. Each turn it sees what is
known so far and what its last steps returned, including what the cage refused and why, and
**proposes one step** as JSON: an action, its parameters and a short thought, and, if it can,
the goal the step serves, the earlier steps it builds on and what it expects. The cage runs it
or refuses it, and the loop repeats until the model says it is done or its budget
(`llm.max_steps`, which grows on a
[big network](getting-started.md#big-networks)) runs out. Then it orders the routes the fixed rules found, with one sentence
each on why; that is all the text it adds to the report.

One `port_scan` can cover up to 32 hosts (`targets`), each checked against the scope by the
cage. Before its first follow-up, every live host must have had a port scan: a follow-up
proposed earlier goes back to the model with the hosts still to scan. If the budget runs out
first, the scripted planner scans the rest, and the report says that it did. A host that was
never port-scanned shows as *not port-scanned* in the results, never as *no open ports*.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#11283B", "primaryTextColor": "#FFFFFF", "primaryBorderColor": "#11283B", "lineColor": "#5C7A99", "fontFamily": "monospace"}}}%%
flowchart LR
    G["goals +<br/>what is known"] --> L
    L["local model<br/>via Ollama<br/>(on your machine)"] -->|"proposes one step:<br/>action · params · thought"| C
    C{"cage:<br/>allowed &<br/>in scope?"}
    C -->|yes| R["run the action"]
    C -->|"no"| X["refuse<br/>+ audit"]
    R -->|what the step found| L
    R -->|telemetry| D["detections"]

    classDef zone fill:#F4F7FA,stroke:#11283B,stroke-width:2px,color:#11283B
    class C zone
```

Every run uses the local model. The scripted planner only drives the practice lab's fixed
test scenarios (`config/lab.yaml`, CI, `pta eval-agent` comparisons) and takes over when the
model gets stuck.

```bash
make lab-llm-pull          # once: download the model (qwen3.5:4b, 3.3 GB); the only step that uses the internet
make demo                  # the whole demo with the local model choosing every step
make lab-llm               # or only the scenario, on a running lab
```

```text
[  20s] ping_sweep         10.66.2.8/29  I need to discover which hosts in the scope are live before I can scan them ...
[  44s] port_scan          10.66.2.10    I have identified four live hosts but have not yet scanned their ports. ...
[ 356s] service_detect     10.66.2.13    The port scan revealed several services (DNS, Kerberos, LDAP, etc.) but without product/version details. ...
[ 390s] ldap_query         10.66.2.13    I have identified 10.66.2.13 as a potential domain controller due to its open DNS (53), Kerberos (88), and LDAP (389) ports. ...
[ 559s] kerbrute_userenum  10.66.2.13    I have identified the domain controller at 10.66.2.13 and the AD domain 'dolos.lab'. The next most valuable step is to enumerate users ...
[ 639s] smb_enum           10.66.2.13    ... perform null-session enumeration on this host to discover more users, groups, and potentially shared resources ...
[2072s] smb_enum           10.66.2.10    ... enumerate local users on the web server (10.66.2.10) using SMB null sessions ...
```

Steps from a real run of the default model, `qwen3.5:4b`, taken from its audit log, with the
thoughts shortened. It found the four hosts, worked out from the open DNS, Kerberos and LDAP
ports that .13 is the domain controller, confirmed the domain over LDAP, and then enumerated the
users with the domain it had learned itself. Every step was its own choice. It also made a small
model's mistakes: 8 of its answers were no usable step (mostly steps it had already taken, which
Dolos turned away), and near the end it tried SMB on the web server, which has none. The run
took 36 minutes on 4 CPU cores. If a model gets stuck, the scripted planner takes over; the
report tells you which planner chose each step.

## The model's instructions

The model gets the same fixed instructions on every network, as you would brief a triage agent:
its role and goals, the order of work, which action to use for what, and how to follow a lead.
They are general on purpose. They hold no address, port or name of any network, and tests check
that they name nothing from the practice labs. You can read the whole text as `SYSTEM_PROMPT` in
[`llm.py`](../src/pta/planner/llm.py).

Dolos does not point out what a result means. If a page title names another server, the model has
to notice it and decide to follow it. What is found that way is the model's own work. At each
turn it sees the results of its whole run (up to 40 steps), so an early lead does not disappear.

A result does say exactly what was checked. "Nothing open" names the ports the scan looked at, and a
web server that gives no response over https is reported with "http was not tried".

Two small things save it a wasted turn. A port scan or UDP scan with both `ports` and `top_ports`
runs with `ports` only (the audit log records it as `repaired`), and a version scan of software
that is already identified goes back to the model.

## Choosing a model

You choose the model, to match the machine you give it. `./dolos init` looks at the memory, CPU
cores, GPU and free disk space, advises the best fit, and offers to download your choice.

**Which machine to give it.** Pick the row that matches what you want, and size the VM to it:

| Setup | Cores | Memory | GPU | Disk | Model | What to expect |
|---|---|---|---|---|---|---|
| AI on a small VM | 4 | 8 GB | none | 40 GB | `qwen3.5:4b` | about a minute and a quarter per step: a lab run took up to 38 minutes |
| AI on a larger VM | 4 to 8 | 16 GB | none | 50 GB | `qwen3.5:9b` | about two and a half minutes per step: in the realistic lab every run reached the one-hour limit after 25 or 26 of its 30 steps |
| **Best value** | 4 to 8 | 16 to 32 GB | NVIDIA, 16 GB (such as a T4) | 64 GB | `qwen3.5:9b` or `gemma4:12b` | a few seconds per step |
| Strongest | 8 or more | 32 GB or more | NVIDIA, 24 GB (such as an A10 or RTX 4090) | 100 GB | `qwen3.5:27b` | the best planning |

- **No GPU? That is fine, it just takes longer.** Dolos runs the AI on a plain CPU as well, with
  the same model making the same choices; every step simply waits longer for it. Start the
  run and let it work; on a real network, plan for about an hour per /24 (see
  [Big networks](getting-started.md#big-networks)). A GPU only makes it faster. The CPU times are what the models took on 4 cores in our
  lab; the GPU rows are our estimates, as we have not run Dolos on a GPU yet.
- **Disk** covers the operating system, the Docker images (Ollama alone is about 8.5 GB, the
  Kusto emulator 4.7 GB) and the model, with room for logs and reports.
- **Memory** is for the whole VM. The model takes most of it: `qwen3.5:9b` used about 7.5 GB
  on a CPU.

**The models.** The advice `./dolos init` gives, per model:

| Model | Download | Without a GPU | With a GPU | Good for |
|---|---|---|---|---|
| `qwen2.5:3b` | 1.9 GB | 6 GB memory | 4 GB | the smallest VM; the script often takes over halfway |
| `qwen3.5:4b` | 3.3 GB | 8 GB memory, 2 cores | 6 GB | the default: found 86 to 90% of the realistic lab, more than the script |
| `qwen3.5:9b` | 6.6 GB | 16 GB memory, 4 cores | 8 GB | a VM with 16 GB; steadier (90% of the realistic lab in every run), but slower |
| `gemma4:12b` | 8 GB | not advised | 12 GB | a mid-range GPU |
| `qwen3.5:27b` | 17.5 GB | not advised | 24 GB | a large GPU |
| `qwen3.5:35b` | 22.1 GB | 40 GB memory, 8 cores | 32 GB | a large server, also without a GPU |

The advice is not a limit: pick another one and you only get a warning. Switch at any time. This
changes one line in `config/scope.yaml` and offers the download:

```bash
./dolos model                 # shows the list, with the advice for this machine
./dolos model qwen3.5:9b      # or name one directly
```

- **What we tested.** We ran the models below in the easy practice lab, on 4 CPU cores without
  a GPU. `pta eval-agent` scores each run against what the lab holds:

  | Planner | Runs | Found | Found by the model itself | Time per run |
  |---|---|---|---|---|
  | script (no AI) | 2 | 100% | - | 2 minutes |
  | `qwen3.5:4b` | 2 | 100% | 96 to 100% | 18 to 37 minutes |

  This lab is easy: every fact is behind a common port and a fixed follow-up, so a model and
  the scripted baseline both find all of it, and it cannot tell them apart. It checks that the
  model can drive a whole run. In one run `qwen3.5:4b` found everything by itself: every host
  and open port, the domain and its controller, all five users and the share, without running
  a step twice or guessing the domain. In the other it got stuck after 18 steps with 96% found,
  and the script did the rest. The comparison of models, `qwen3.5:4b` against `qwen3.5:9b`,
  is in the [realistic scenario](practice-lab.md), which does tell them apart. Time per run
  depends on the hardware (see the *Without a GPU* column above), not on the quality of the choices.
  `qwen2.5:3b` was only measured with an earlier version of Dolos, where it kept getting
  stuck and the script did much of its work. The larger models are not tested yet; their
  memory and core figures are our estimates.
- **Any local model works** if Ollama can serve it with structured output. Models that run in
  Ollama's own cloud are refused: scan results stay on your machine.
- **GPU.** With an NVIDIA driver and the NVIDIA Container Toolkit on the host, `./dolos` gives
  the model the GPU by itself (`DOLOS_GPU=0` turns that off). We have not tested this on a GPU
  machine yet.
- **Without a GPU** every step waits for the model: one to one and a half minutes on 4 cores,
  about two and a half with `qwen3.5:9b`. If an answer takes longer than `llm.timeout_s`
  (default 1200 seconds), the script takes over.
- **In the practice lab** the model is set in `config/lab-llm.yaml`. Change it there, download
  it with `MODEL=qwen3.5:9b make lab-llm-pull`, and run `make lab-up` to rebuild the image.

## Good to know

- **Local and isolated.** In the lab Ollama runs at `10.66.2.200` on the internal lab
  network, with no route to the internet; Zeek ignores its traffic, which is not recon. In your
  own network it listens on
  `127.0.0.1:11434` only.
- **Contained.** The model only proposes. Each step goes through the cage like any other:
  unknown actions, wrong parameters, targets outside the scope, excluded hosts and hosts the
  operator skipped at the approval are refused and audited, with the model's thought as
  `thought`. While the model drives, the scripted planner proposes nothing: every step that
  ran was the model's choice.
- **Untrusted input.** Service names, versions and script output come from the scanned hosts
  and could contain text aimed at the model. They are cleaned, cut short and marked as data in
  the prompt. A model that still obeys such text can do no more than the read-only actions
  inside the scope.
- **Finds other gaps.** A model takes other paths than the script. If it reads an SSH host
  key only once, that is too little for `ssh_fingerprinting` (three failed handshakes), and
  the report lists T1595.002 as a blind spot: a real gap in the rule set.
- **Falls back.** If the model cannot be reached or keeps giving unusable answers
  (`llm.max_invalid` in a row), the scripted planner takes over from what is known, and the
  results and the audit log say so, and at which step.
- **Context window.** The prompt grows with what the run finds. `llm.num_ctx` (default 16384
  tokens) sets how much the model reads at once; raise it for large scopes, at the cost of
  memory. Beyond 30 live hosts, hosts with nothing to show (no open port, nothing learned)
  are listed by address only, so the prompt grows much more slowly. If a prompt still does not fit, Dolos asks once more with a shorter step history
  before the script takes over, and the audit log records that as `context_trimmed`.
- **Hardware.** It runs on a CPU: on 4 cores, each step takes the model a while to choose.
  The Ollama image is large (about 8.5 GB), and the [model](#choosing-a-model) comes on top.
