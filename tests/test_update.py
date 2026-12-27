"""./dolos update: which commit it moves to. Real git, a stand-in for docker."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash")


def git(cwd, *args):
    return subprocess.run([shutil.which("git"), "-c", "user.name=t", "-c",
                           "user.email=t@example.com", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, version, text):
    (repo / "pyproject.toml").write_text(f'version = "{version}"\n')
    (repo / "code").write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", text)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def site(tmp_path):
    """An upstream with releases v1.1.0 and v1.10.0 and newer work, and a clone at v1.1.0."""
    up = tmp_path / "up"
    (up / "deploy").mkdir(parents=True)
    for name in ("dolos", "docker-compose.yml"):
        shutil.copy(ROOT / "deploy" / name, up / "deploy" / name)
    (up / ".gitignore").write_text("deploy/out/\ndeploy/config/\n")
    git(up, "init", "-q", "-b", "main")
    refs = {"v1.1.0": commit(up, "1.1.0", "one")}
    git(up, "tag", "v1.1.0")
    git(tmp_path, "clone", "-q", str(up), "here")
    refs["v1.10.0"] = commit(up, "1.10.0", "two")
    git(up, "tag", "v1.10.0")
    refs["main"] = commit(up, "1.10.0", "unreleased")
    git(up, "tag", "v2.0.0-rc1")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text("#!/bin/sh\nexit 0\n")
    (bin_ / "docker").chmod(0o755)

    def update(*args, **env):
        return subprocess.run([BASH, str(tmp_path / "here/deploy/dolos"), "update", *args],
                              capture_output=True, text=True, timeout=30, check=False,
                              env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}",
                                   "DOLOS_GPU": "0", **env})

    return tmp_path / "here", refs, update


def head(repo):
    return git(repo, "rev-parse", "HEAD")


def test_it_moves_to_the_newest_release_not_to_main(site):
    here, refs, update = site
    out = update()
    assert out.returncode == 0, out.stderr
    assert head(here) == refs["v1.10.0"] and "1.1.0 -> 1.10.0" in out.stdout


def test_main_is_a_choice_and_never_a_downgrade_afterwards(site):
    here, refs, update = site
    out = update("--main")
    assert out.returncode == 0 and "unreleased" in out.stderr and head(here) == refs["main"]
    out = update()
    assert "already newer" in out.stderr and head(here) == refs["main"]


def test_local_changes_stop_it(site):
    here, refs, update = site
    (here / "code").write_text("mine")
    assert update().returncode == 1 and head(here) == refs["v1.1.0"]


def test_the_signed_image_is_only_used_on_its_own_release(site):
    here, refs, update = site
    assert update("--main", DOLOS_IMAGE="ghcr").returncode == 1
    git(here, "fetch", "-q", "origin")
    git(here, "merge", "-q", "--ff-only", "origin/main")
    up = subprocess.run([BASH, str(here / "deploy/dolos"), "up"], capture_output=True,
                        text=True, check=False, timeout=30,
                        env={**os.environ, "DOLOS_GPU": "0", "DOLOS_IMAGE": "ghcr",
                             "PATH": f"{here.parent / 'bin'}:{os.environ['PATH']}"})
    assert up.returncode == 1 and "not release v1.10.0" in up.stderr
