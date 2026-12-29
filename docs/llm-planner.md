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
[  35s] ping_sweep         10.66.2.128/27  No hosts are known yet in either network. I must start by sweeping both networks to find live hosts.
[ 386s] cldap_ping         10.66.2.130     ... Host 10.66.2.130 shows ports 53, 88, 135, 139, 389, 445, ...
[ 689s] dns_zone_transfer  10.66.2.137     ... The next logical step is to verify if the DNS server (10.66.2.137) allows zone transfers ...
[1874s] tls_cert_inspect   10.66.2.138     ... I need to inspect its TLS certificate to extract host names and potentially other system names ...
[2387s] port_scan          10.66.3.38      The certificate on 10.66.2.138 mentions 'signin.halden.lab' and points to IP 10.66.3.38. This is a strong lead ...
[2541s] web_fingerprint    10.66.3.38      Host 10.66.3.38 has an open port 8443 (HTTPS) but we haven't checked it yet. ...
```

Steps from a real run of `qwen3.5:9b` in the [company lab](practice-lab.md), with the thoughts
shortened. It worked out which host is the domain controller, read the DNS zone, and followed an
address in a certificate to a service behind a firewall that no sweep finds. It also made a small
model's mistakes: 5 of its answers were no usable step, the cage refused 2, and it left most other
leads unfollowed. The run reached its one-hour limit after 23 steps on 4 CPU cores. If a model gets
stuck, the scripted planner takes over; the report tells you which planner chose each step.

## Recon first, then the leads

A small model that scans, looks after its list and hunts at the same time overlooks what a result
names. So the model drives a run in two parts:

1. **Recon.** Go broad: sweep every network, port-scan every live host, and give each host a first
   look that fits its open ports (the title of a web page, the shares of a file server, the
   system description over SNMP). Dolos keeps the list of what is left and shows it: which host still lacks
   which check. The list follows from the open ports only, not from what a result says.
2. **Leads.** The model gets one separate question: what do these results name that nobody looked at
   yet? It answers with a list of addresses and ports, and then checks them, those with a port
   first. After that it reads its results again, with the new ones under a heading of their own.

Recon ends when every host had its first look, when the model says it is done, at half of the
run's time, or at two thirds of its steps, whichever comes first. The audit log records it
(`recon_ended`), and every reading with the leads it gave (`read_results`).

**The leads are the model's own.** Dolos never adds one. It drops what cannot be a lead: an address
that no result holds, or one outside the scope or on the exclusion list. It crosses a lead off once it
was checked. For leads without a port it writes out the one scan that covers them all, and a check
of a few ports does not count as that scan.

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
web server that gives no response over https is reported with "http was not tried". If no scan saw
that port open, the result says so instead. A web page counts as looked at when it answered, or when
both http and https were tried.

A few small things save it a wasted turn. `port_check` is a port scan of ports named by number: the
model picks it to check one lead, and it runs as a `port_scan`. A port scan or UDP scan with both `ports` and `top_ports`
runs with `ports` only (the audit log records it as `repaired`), and a version scan of software
that is already identified goes back to the model.

## Choosing a model

You choose the model, to match the machine you give it. `./dolos init` looks at the memory, CPU
cores, GPU and free disk space, advises the best fit, and offers to download your choice.

**Which machine to give it.** Pick the row that matches what you want, and size the VM to it:

| Setup | Cores | Memory | GPU | Disk | Model | What to expect |
|---|---|---|---|---|---|---|
| AI on a small VM | 4 | 8 GB | none | 40 GB | `qwen3.5:4b` | about a minute and a quarter per step |
| AI on a larger VM | 4 to 8 | 16 GB | none | 50 GB | `qwen3.5:9b` | two and a half to three minutes per step: about 20 to 23 steps in an hour |
| **Best value** | 4 to 8 | 16 to 32 GB | 16 GB | 64 GB | `qwen3.5:9b` or `gemma4:12b` | a few seconds per step |
| Strongest | 8 or more | 32 GB or more | 24 GB | 100 GB | `qwen3.5:27b` | the best planning |

- **No GPU? That is fine, it just takes longer.** Dolos runs the AI on a plain CPU as well, with
  the same model making the same choices; every step simply waits longer for it. Start the
  run and let it work; on a real network, plan for about an hour per /24 (see
  [Big networks](getting-started.md#big-networks)). A GPU only makes it faster. The CPU times are what the models took on 4 cores in our
  lab; the GPU rows are our estimates, as we have not run Dolos on a GPU yet.
- **Disk** covers the operating system, the Docker images (Ollama alone is about 8.5 GB) and
  the model, with room for logs and reports.
- **Memory** is for the whole VM. The model takes most of it: `qwen3.5:9b` used about 7.5 GB
  on a CPU.

**The models.** The advice `./dolos init` gives, per model:

| Model | Download | Without a GPU | With a GPU | Good for |
|---|---|---|---|---|
| `qwen2.5:3b` | 1.9 GB | 6 GB memory | 4 GB | the smallest VM; the script often takes over halfway |
| `qwen3.5:4b` | 3.3 GB | 8 GB memory, 2 cores | 6 GB | the default: runs on a small VM; not measured on the company lab yet |
| `qwen3.5:9b` | 6.6 GB | 16 GB memory, 4 cores | 8 GB | a VM with 16 GB; found 67 to 75% of the unseen lab, the script 40 to 60% |
| `gemma4:12b` | 8 GB | not advised | 12 GB | a mid-range GPU |
| `qwen3.5:27b` | 17.5 GB | not advised | 24 GB | a large GPU |
| `qwen3.5:35b` | 22.1 GB | 40 GB memory, 8 cores | 32 GB | a large server, also without a GPU |

The advice is not a limit: pick another one and you only get a warning. Switch at any time. This
changes one line in `config/scope.yaml` and offers the download:

```bash
./dolos model                 # shows the list, with the advice for this machine
./dolos model qwen3.5:9b      # or name one directly
```

- **What we tested.** We ran `qwen3.5:9b` and the scripted baseline three times each in a lab the
  agent was never tuned on, on 4 CPU cores with 16 GB memory and no GPU.
  The model found 67 to 75% of what the lab holds, the script 40 to 60%; the model found two to five of
  the six hidden services, the script none. In one of the three runs the script took over for the
  last steps. The whole table, with what went wrong, is in
  [Practice lab](practice-lab.md#the-results-on-the-unseen-lab). The other models are not measured on
  this lab yet; the memory and core figures of the larger ones are our estimates.
- **Any local model works** if Ollama can serve it with structured output. Models that run in
  Ollama's own cloud are refused: scan results stay on your machine.
- **GPU.** With an NVIDIA driver and the NVIDIA Container Toolkit on the host, `./dolos` gives
  the model the GPU by itself (`DOLOS_GPU=0` turns that off). We have not tested this on a GPU
  machine yet.
- **AMD GPU.** `./dolos` also finds an AMD card with 4 GB or more, and a large
  built-in AMD GPU that shares the machine's memory. The host needs a recent Linux kernel and no
  extra driver: Ollama reaches the GPU through Vulkan. Run Dolos directly on that machine; a
  virtual machine does not see the GPU unless you pass it through. In the practice lab, add
  `GPU=amd` to the `make` commands. To check it, run `docker compose --profile llm exec ollama
  ollama ps` in `deploy/` during a run: the `PROCESSOR` column must say GPU. We have not tested
  this on a real AMD GPU yet.
- **Without a GPU** every step waits for the model: one to one and a half minutes on 4 cores,
  two and a half to three with `qwen3.5:9b`. If an answer takes longer than `llm.timeout_s`
  (default 1200 seconds), the script takes over.
- **In the practice lab** the model is set in `config/lab-llm.yaml`. Change it there, download
  it with `MODEL=qwen3.5:9b make lab-llm-pull`, and run `make lab-up` to rebuild the image.

## Testing a change to the agent

A full run takes an hour or two on a CPU. Two commands test a change in minutes. They are for
tuning: the result of a whole run is what counts.

```bash
pta eval-moments                                   # nine invented situations, no network needed
pta replay-recon config/lab-company.yaml --minutes 15     # repeat a run's recon, then part 2
pta replay-recon config/lab-company.yaml --readings 5     # only the question about leads, 5 times
```

`eval-moments` plays the steps of a small invented network against a fake one (no packet is sent)
and checks whether the model's next step is a good one. The situations are in
[`lab/moments.yaml`](../lab/moments.yaml).

`replay-recon` takes the recon steps of an earlier run from its audit log and runs them again without
the model. That takes about half a minute instead of an hour. Then the model starts at part 2. With
`--whole` it also repeats the steps after recon, so a round goes on where the last one ended. Every
step passes the cage again, the replay writes its own audit log (`--log`), and a config with
`environment: production` is refused.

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
- **Gets stuck.** A step the model repeats is taken off its list for the next question. If it
  still gets stuck during recon (`llm.max_invalid` unusable answers in a row) and every live
  host was port-scanned, it goes on to the leads.
- **Falls back.** If the model cannot be reached, or gets stuck anywhere else, the scripted planner takes over from what is known, and the
  results and the audit log say so, and at which step.
- **Context window.** The prompt grows with what the run finds. `llm.num_ctx` (default 16384
  tokens) sets how much the model reads at once; raise it for large scopes, at the cost of
  memory. Beyond 30 live hosts, hosts with nothing to show (no open port, nothing learned)
  are listed by address only, so the prompt grows much more slowly. If a prompt still does not fit, Dolos asks once more with a shorter step history
  before the script takes over, and the audit log records that as `context_trimmed`.
- **Hardware.** It runs on a CPU: on 4 cores, each step takes the model a while to choose.
  The Ollama image is large (about 8.5 GB), and the [model](#choosing-a-model) comes on top.
