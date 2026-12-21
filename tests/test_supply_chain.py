"""What goes into the image is pinned, and the container in your network runs unprivileged.

These are the claims the README and docs/production make about the supply chain and the
runtime; the tests keep them true."""

import re
import tomllib
from pathlib import Path

import yaml
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def _compose(path: str) -> dict:
    return yaml.safe_load((ROOT / path).read_text())["services"]


def _locked() -> dict[str, str]:
    pins = re.findall(r"^([a-z0-9._-]+)==([^\s\\]+)", (ROOT / "requirements.lock").read_text(),
                      re.M)
    return {name.replace("_", "-"): version for name, version in pins}


def test_every_runtime_dependency_is_locked_with_hashes():
    locked = _locked()
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    for dep in map(Requirement, deps):
        name = dep.name.lower().replace("_", "-")
        assert name in locked, f"{name} is not in requirements.lock: run pip-compile"
        assert dep.specifier.contains(locked[name]), f"{name}=={locked[name]} vs {dep}"
    lock = (ROOT / "requirements.lock").read_text()
    for block in re.split(r"\n(?=[a-z0-9._-]+==)", lock.split("\n", 6)[-1]):
        if "==" in block:
            assert "--hash=sha256:" in block, block.splitlines()[0]


def test_the_image_installs_only_locked_and_hashed_packages():
    dockerfile = (ROOT / "lab/attacker/Dockerfile").read_text()
    assert "--require-hashes -r requirements.lock" in dockerfile
    assert "pip install --no-cache-dir --no-deps --no-build-isolation ." in dockerfile
    froms = re.findall(r"^FROM (\S+)", dockerfile, re.M)
    assert froms and all(DIGEST.search(image) for image in froms), froms
    assert re.search(r"^USER 10001$", dockerfile, re.M)


def test_ffuf_and_kerbrute_are_built_without_their_vulnerable_code():
    """The published ffuf 2.3.0 carries brotli 1.0.5 and kerbrute 1.0.3 was built with Go 1.13;
    both are built from checksum-verified source instead, with the fixed brotli."""
    dockerfile = (ROOT / "lab/attacker/Dockerfile").read_text()
    assert "releases/download" not in dockerfile.split("httpx_")[-1]
    assert "github.com/andybalholm/brotli@v1.2.7" in dockerfile
    assert "GOTOOLCHAIN=local" in dockerfile and "GOFLAGS=-trimpath" in dockerfile
    assert "GONOSUMDB" not in dockerfile and "GOSUMDB=off" not in dockerfile
    assert "COPY --from=gotools /out/ffuf /out/kerbrute /usr/local/bin/" in dockerfile


def test_external_images_are_pinned_by_digest():
    for path in ("deploy/docker-compose.yml", "lab/docker-compose.yml"):
        for name, service in _compose(path).items():
            image = service.get("image", "")
            if "build" in service or image.startswith("pta-lab-"):
                continue   # built here from pinned sources
            assert DIGEST.search(image), f"{path}: {name} image {image!r} is not pinned"


def test_github_actions_are_pinned_by_commit():
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        for uses in re.findall(r"uses:\s*(\S+)", workflow.read_text()):
            assert re.search(r"@[0-9a-f]{40}$", uses), f"{workflow.name}: {uses}"


def test_the_container_in_your_network_is_unprivileged():
    services = _compose("deploy/docker-compose.yml")
    dolos = services["dolos"]
    assert dolos["user"].startswith("${DOLOS_UID")
    assert dolos["cap_drop"] == ["ALL"] and dolos["cap_add"] == ["NET_RAW"]
    assert dolos["read_only"] is True and "privileged" not in dolos
    assert "dolos dashboard --always-on" in dolos["command"][-1]
    assert "--bind" not in dolos["command"][-1]     # 127.0.0.1, the default
    zeek = services["zeek"]
    assert zeek["cap_drop"] == ["ALL"] and set(zeek["cap_add"]) == {"NET_RAW", "NET_ADMIN"}
    assert zeek["user"].startswith("${DOLOS_UID") and zeek["build"]["context"] == "zeek"
    sensor = (ROOT / "deploy/zeek/Dockerfile").read_text()
    assert all(DIGEST.search(i) for i in re.findall(r"^FROM (\S+)", sensor, re.M))
    assert "setcap cap_net_raw,cap_net_admin+eip" in sensor and "purge -y libcap2-bin" in sensor
    for name, service in services.items():
        assert not service.get("privileged"), name
        for port in service.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} publishes {port} beyond localhost"


def test_the_image_keeps_the_ip_tool_that_dolos_init_needs():
    """iproute2 depends on libcap2-bin: purging that once removed `ip` as well."""
    dockerfile = (ROOT / "lab/attacker/Dockerfile").read_text()
    assert "iproute2" in dockerfile and "&& ip -V" in dockerfile
    assert "purge -y libcap2-bin" not in dockerfile and "autoremove" not in dockerfile
