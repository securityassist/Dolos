"""Choosing a local model: advice by machine, the menu, and changing an existing config."""

import argparse

import pytest

from pta import models, setup_wizard
from pta.config import LlmSettings, load_config
from pta.models import Machine

CONFIG = """# my config
environment: lab
scope:
  - 10.0.0.0/24
planner: llm
llm:
  # a comment
  model: qwen2.5:3b   # small
  max_steps: 12
seed: 4
"""


@pytest.mark.parametrize(("ram", "cpus", "disk", "gpu", "expected"), [
    (4, 2, 100, 0, "qwen2.5:3b"),      # nothing fits well: the lightest
    (7.6, 4, 100, 0, "qwen3.5:4b"),
    (15.6, 4, 100, 0, "qwen3.5:9b"),
    (15.6, 2, 100, 0, "qwen3.5:4b"),   # too few cores for the 9B
    (15.6, 4, 7, 0, "qwen3.5:4b"),     # too little disk for the 9B
    (15.6, 4, 3.5, 0, "qwen2.5:3b"),   # hardly any disk
    (32, 4, 100, 0, "qwen3.5:9b"),     # GPU-only models are never advised for a CPU
    (64, 16, 100, 0, "qwen3.5:35b"),
    (16, 4, 100, 12, "gemma4:12b"),
    (32, 8, 100, 24, "qwen3.5:27b"),
    (32, 8, 15, 24, "gemma4:12b"),     # a large GPU, but no disk for the 27B
])
def test_advice_follows_memory_cores_disk_and_gpu(ram, cpus, disk, gpu, expected):
    machine = Machine(ram, cpus, disk, gpu)
    assert models.recommend(machine).name == expected
    assert f"{expected} " in next(x for x in models.menu(machine).splitlines() if "<- adv" in x)


def test_the_menu_says_when_more_disk_would_help():
    assert "with 6 GB more free disk this machine could run qwen3.5:9b" in models.menu(
        Machine(16, 4, 4))
    assert "Tip" not in models.menu(Machine(16, 4, 100))


def test_a_downloaded_model_needs_no_disk(monkeypatch):
    assert models.recommend(Machine(16, 4, 1, 0, frozenset({"qwen3.5:9b"}))).name == "qwen3.5:9b"
    free = models.detect_machine().disk_gb
    monkeypatch.setenv("DOLOS_MODELS", "qwen3.5:4b x:1 ")
    monkeypatch.setenv("DOLOS_GPU_MB", "24576")
    monkeypatch.setenv("DOLOS_RESERVE_GB", "9")
    m = models.detect_machine()
    assert m.downloaded == {"qwen3.5:4b", "x:1"} and m.gpu_gb == 24
    assert m.disk_gb == pytest.approx(free - 9, abs=0.5)


def test_a_choice_that_does_not_fit_is_allowed_with_a_warning():
    small = Machine(8, 4, 5)
    disk, memory = models.warnings("qwen3.5:35b", small)
    assert "disk" in disk and "memory" in memory
    assert "slow" in models.warnings("qwen3.5:27b", Machine(64, 8, 100))[0]
    assert models.warnings("qwen2.5:3b", small) == []
    assert models.warnings("gemma4:12b", Machine(16, 4, 100, 12)) == []
    assert "not on the list" in models.warnings("llama3.1:8b", small)[0]


def test_a_typo_asks_again_and_any_local_name_is_fine(capsys):
    answers = iter(["9", "no such model!", "gpt-oss:120b-cloud", "llama3.1:8b"])
    assert setup_wizard.ask_model(lambda q: next(answers)) == "llama3.1:8b"
    assert "cloud" in capsys.readouterr().out


def test_cloud_models_are_refused():
    for name in ("glm-4.6:cloud", "gpt-oss:120b-cloud"):
        with pytest.raises(ValueError, match="cloud"):
            LlmSettings(model=name)


def test_dolos_model_changes_one_line(tmp_path, capsys):
    path = tmp_path / "scope.yaml"
    path.write_text(CONFIG)
    args = argparse.Namespace(config=str(path), name="3")
    assert setup_wizard.model_main(args) == 0
    cfg = load_config(str(path))
    assert cfg.llm.model == "qwen3.5:9b" and cfg.llm.max_steps == 12 and cfg.seed == 4
    assert path.read_text().replace("qwen3.5:9b", "qwen2.5:3b   # small") == CONFIG
    args.name = "x:cloud"
    before = path.read_text()
    assert setup_wizard.model_main(args) == 2 and path.read_text() == before


def test_a_config_without_an_llm_section_gets_one(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text("environment: lab\nscope:\n  - 10.0.0.0/24\n")
    models.set_model(path, "qwen2.5:7b")
    assert load_config(str(path)).llm.model == "qwen2.5:7b"
