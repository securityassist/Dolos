"""./dolos and an AMD GPU: when the model gets it. A pretend /sys and /dev, a stand-in docker."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
GB = 1024**3


@pytest.fixture
def dolos(tmp_path):
    """Runs `./dolos down` on a pretend machine; returns the compose call it made."""
    deploy, host, bin_ = tmp_path / "deploy", tmp_path / "host", tmp_path / "bin"
    for d in (deploy, bin_, host / "dev/dri", host / "sys/class/kfd/kfd/topology/nodes/1"):
        d.mkdir(parents=True)
    for name in ("dolos", "docker-compose.yml"):
        shutil.copy(ROOT / "deploy" / name, deploy / name)
    (bin_ / "docker").write_text('#!/bin/sh\necho "$@"\n')
    (bin_ / "nvidia-smi").write_text("#!/bin/sh\nexit 1\n")
    for f in bin_.iterdir():
        f.chmod(0o755)

    def run(vendor="0x1002", vram=0, gtt=0, gfx="100300", kfd=True, **env):
        card = host / "sys/class/drm/card1/device"
        card.mkdir(parents=True)
        (card / "vendor").write_text(vendor + "\n")
        (card / "mem_info_vram_total").write_text(f"{vram * GB}\n")
        (card / "mem_info_gtt_total").write_text(f"{gtt * GB}\n")
        (host / "sys/class/kfd/kfd/topology/nodes/1/properties").write_text(
            f"simd_count 80\ngfx_target_version {gfx}\n")
        if kfd:
            (host / "dev/kfd").touch()
        out = subprocess.run(
            [shutil.which("bash"), "-x", str(deploy / "dolos"), "down"], capture_output=True,
            text=True, timeout=30, check=False,
            env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}",
                 "DOLOS_HOST_ROOT": str(host), **env})
        assert out.returncode == 0, out.stderr
        mb = [x.split("=", 1)[1] for x in out.stderr.splitlines()
              if x.startswith("+ DOLOS_GPU_MB=")][-1].strip("'")
        return "docker-compose.amd.yml" in out.stdout, mb

    return run


@pytest.mark.parametrize(("machine", "gb"), [
    ({"vram": 16, "gtt": 32}, 16),                      # a card: only its own memory counts
    ({"vram": 0, "gtt": 62, "gfx": "110501"}, 62),      # a large built-in GPU, shared memory
    ({"vram": 96, "gtt": 16, "gfx": "110501"}, 96),     # the same, memory reserved in the BIOS
])
def test_an_amd_gpu_is_used(dolos, machine, gb):
    assert dolos(**machine) == (True, str(gb * 1024))


@pytest.mark.parametrize("machine", [
    {"vram": 0, "gtt": 30},                             # an ordinary built-in GPU
    {"vendor": "0x8086", "vram": 16},                   # not AMD
    {"vram": 16, "kfd": False},                         # no driver
    {"vram": 16, "DOLOS_GPU": "0"},                     # turned off
])
def test_otherwise_the_model_stays_on_the_processor(dolos, machine):
    assert dolos(**machine) == (False, "")


def test_the_amd_file_changes_only_the_model_server():
    amd = yaml.safe_load((ROOT / "deploy/docker-compose.amd.yml").read_text())
    assert set(amd["services"]) == {"ollama"}
    assert set(amd["services"]["ollama"]) == {"devices", "environment"}
