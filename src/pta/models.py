"""The local models `dolos init` and `dolos model` offer, and which one suits this machine.

The operator decides: the advice is a default, not a limit, and any other model that Ollama
serves locally can be typed in by name.
"""

from __future__ import annotations

import math
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Model:
    name: str
    download_gb: float
    ram_gb: int      # memory the host needs to run it on the CPU, with room for the rest
    gpu_gb: int      # GPU memory that holds it
    cores: int       # fewer CPU cores than this make it painfully slow; 0: GPU only
    note: str


# Smallest first. Downloads are the sizes in the Ollama registry (December 2026); the memory
# and core figures are our estimates.
MODELS = (
    Model("qwen2.5:3b", 1.9, 6, 4, 1, "lightest, weakest choices: the script often takes over"),
    Model("qwen3.5:4b", 3.3, 8, 6, 2, "the default: found 86 to 90% of the realistic lab"),
    Model("qwen3.5:9b", 6.6, 16, 8, 4, "steadier: found 90% of the realistic lab, slow on a CPU"),
    Model("gemma4:12b", 8.0, 20, 12, 0, "for a mid-range GPU"),
    Model("qwen3.5:27b", 17.5, 32, 24, 0, "strong, for a large GPU"),
    Model("qwen3.5:35b", 22.1, 40, 32, 8, "also for a large server without a GPU"),
)
DEFAULT = "qwen3.5:4b"   # measured in the lab: it found more than the script on its own
SLACK = 0.93        # a "16 GB" machine reports a little less
DISK_SPARE_GB = 3   # keep this free after the download: logs, reports, the Kusto database


@dataclass(frozen=True)
class Machine:
    ram_gb: float
    cpus: int
    disk_gb: float                        # free, after what Dolos itself still has to download
    gpu_gb: float = 0.0                   # 0: no GPU that the model container can use
    downloaded: frozenset[str] = frozenset()

    def describe(self) -> str:
        gpu = f"GPU with {self.gpu_gb:.0f} GB" if self.gpu_gb else "no usable GPU"
        return (f"{self.ram_gb:.0f} GB memory, {self.cpus} CPU cores, {gpu}, "
                f"{max(self.disk_gb, 0):.0f} GB disk free for models")

    def has_room(self, m: Model) -> bool:
        return m.name in self.downloaded or self.disk_gb >= m.download_gb + DISK_SPARE_GB

    def on_gpu(self, m: Model) -> bool:
        return self.gpu_gb >= m.gpu_gb * SLACK

    def runs_well(self, m: Model) -> bool:
        return self.on_gpu(m) or (
            0 < m.cores <= self.cpus and self.ram_gb >= m.ram_gb * SLACK)


def detect_machine() -> Machine:
    """Memory, cores and free disk of this host (a container sees the host's). What only the
    host knows comes from ./dolos: the GPU (DOLOS_GPU_MB), the models already downloaded
    (DOLOS_MODELS) and whether the Ollama image still has to be (DOLOS_RESERVE_GB)."""
    try:
        kb = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text())[1])
    except (OSError, TypeError):
        kb = 0
    gpu, reserve = (os.environ.get(k, "") for k in ("DOLOS_GPU_MB", "DOLOS_RESERVE_GB"))
    return Machine(
        ram_gb=kb / 1024**2, cpus=os.cpu_count() or 1,
        disk_gb=shutil.disk_usage("/").free / 1e9 - (int(reserve) if reserve.isdigit() else 0),
        gpu_gb=int(gpu) / 1024 if gpu.isdigit() else 0.0,
        downloaded=frozenset(os.environ.get("DOLOS_MODELS", "").split()))


def recommend(machine: Machine) -> Model:
    """The largest model that runs well here and fits on the disk; else the smallest."""
    fits = [m for m in MODELS if machine.runs_well(m) and machine.has_room(m)]
    return fits[-1] if fits else MODELS[0]


def warnings(name: str, machine: Machine) -> list[str]:
    model = next((m for m in MODELS if m.name == name), None)
    if model is None:
        return [f"{name} is not on the list: check yourself that it fits this machine"]
    out = []
    if not machine.has_room(model):
        out.append(f"{name} needs {model.download_gb:g} GB of disk plus {DISK_SPARE_GB} GB to "
                   f"spare; there is {max(machine.disk_gb, 0):.0f} GB")
    if not machine.runs_well(model):
        if machine.ram_gb < model.ram_gb * SLACK:
            out.append(f"{name} wants about {model.ram_gb} GB memory, or a GPU with "
                       f"{model.gpu_gb} GB")
        else:
            out.append(f"{name} will be very slow here without a GPU of {model.gpu_gb} GB")
    return out


def menu(machine: Machine) -> str:
    best = recommend(machine)
    lines = [f"This machine: {machine.describe()}", "",
             "     model        download  memory  or GPU"]
    for i, m in enumerate(MODELS, 1):
        if m == best:
            state = "<- advised for this machine"
        elif not machine.runs_well(m):
            state = "(too heavy for this machine)"
        elif not machine.has_room(m):
            state = "(not enough disk space)"
        else:
            state = ""
        lines.append(f"  {i}. {m.name:<12} {m.download_gb:>5.1f} GB  {m.ram_gb:>3} GB  "
                     f"{m.gpu_gb:>3} GB  {m.note} {state}".rstrip())
    better = [m for m in MODELS if machine.runs_well(m)][-1:]
    if better and not machine.has_room(better[0]) and better[0] != best:
        more = better[0].download_gb + DISK_SPARE_GB - machine.disk_gb
        lines += ["", f"  Tip: with {math.ceil(more)} GB more free disk this machine could run "
                      f"{better[0].name}."]
    return "\n".join([*lines, "", "  Or type the name of any other model from the Ollama library."])


def resolve(answer: str) -> str:
    """A menu number or a model name -> the model name."""
    answer = answer.strip()
    if answer.isdigit():
        if not 1 <= int(answer) <= len(MODELS):
            raise ValueError(f"choose 1 to {len(MODELS)}, or type a model name")
        return MODELS[int(answer) - 1].name
    return answer


def set_model(config: Path, name: str) -> None:
    """Change only `llm.model` in an existing config; the rest, comments included, stays."""
    from pta.config import LlmSettings, load_config

    LlmSettings(model=name)
    old = config.read_text(encoding="utf-8")
    new, n = re.subn(r"(?m)^(llm:[^\n]*\n(?:[ \t#][^\n]*\n)*?[ \t]+model:)[^\n]*",
                     lambda m: f"{m[1]} {name}", old, count=1)
    if not n:
        if re.search(r"(?m)^llm:", old):
            raise ValueError(f"no `model:` under `llm:` in {config}: add it by hand")
        new = old.rstrip("\n") + f"\nllm:\n  model: {name}\n"
    config.write_text(new, encoding="utf-8")
    try:
        load_config(str(config))
    except ValueError:
        config.write_text(old, encoding="utf-8")
        raise
